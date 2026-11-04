//! Pure projection of actual environment command responsibility, not authority.
#![cfg_attr(
    not(all(target_os = "linux", feature = "native-local")),
    allow(dead_code)
)]
use migra_contracts::*;
use migra_core::ErrorCode;

#[derive(Default)]
pub(crate) struct Progress {
    pub effect: Option<EffectStatus>,
    pub completed: bool,
    pub replayed: bool,
}
impl Progress {
    pub fn facts(
        &self,
        mutation: bool,
        data_available: bool,
        failure: Option<(ErrorCode, Phase)>,
        reporting_failed: bool,
    ) -> TypedFailureFacts {
        let mut failures = vec![];
        if let Some((code, phase)) = failure {
            let (basis, category) = if phase == Phase::Reporting {
                (FailureBasis::ReportingFailure, FailureCategory::Internal)
            } else {
                match code {
                    ErrorCode::Denied => {
                        (FailureBasis::AuthorityDenied, FailureCategory::Authority)
                    }
                    ErrorCode::Conflict => (FailureBasis::StateConflict, FailureCategory::Conflict),
                    ErrorCode::Unsupported => {
                        (FailureBasis::Unsupported, FailureCategory::Unsupported)
                    }
                    ErrorCode::InvalidInput => (FailureBasis::InvalidInput, FailureCategory::Input),
                    ErrorCode::Internal => {
                        (FailureBasis::InternalFailure, FailureCategory::Internal)
                    }
                    _ => (
                        FailureBasis::UnavailableDependency,
                        FailureCategory::Dependency,
                    ),
                }
            };
            failures.push(TypedFailureFact {
                basis,
                category,
                phase,
                causal_rank: 0,
                obligation: FailureObligation::Contract,
            });
        }
        if reporting_failed
            && !failures
                .iter()
                .any(|failure| failure.basis == FailureBasis::ReportingFailure)
        {
            failures.push(TypedFailureFact {
                basis: FailureBasis::ReportingFailure,
                category: FailureCategory::Internal,
                phase: Phase::Reporting,
                causal_rank: 1,
                obligation: FailureObligation::Contract,
            });
        }
        if mutation && self.effect == Some(EffectStatus::Unknown) {
            failures.push(TypedFailureFact {
                basis: FailureBasis::UnknownEffect,
                category: FailureCategory::Unknown,
                phase: Phase::Materialization,
                causal_rank: 1,
                obligation: FailureObligation::Contract,
            });
        }
        TypedFailureFacts {
            contract: if mutation {
                CompletionContract::Mutation
            } else {
                CompletionContract::Query
            },
            completion: if data_available || self.completed {
                CompletionFact::Met
            } else if self.effect == Some(EffectStatus::Unknown) {
                CompletionFact::Unknown
            } else {
                CompletionFact::NotReached
            },
            dispatch: DispatchStage::NotApplicable,
            effect: self.effect.unwrap_or(EffectStatus::None),
            effect_resolution: if self.effect == Some(EffectStatus::Unknown) {
                EffectResolution::Unresolved
            } else if self.effect.is_some() {
                EffectResolution::Confirmed
            } else {
                EffectResolution::NotApplicable
            },
            condition: ConditionStatus::NotChecked,
            output: OutputKnowledge::Available,
            required_effect: mutation,
            required_condition: false,
            required_completion: false,
            same_request_verified: self.replayed,
            reporting_failed,
            failures,
            queried_subject_effect: None,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn original_success_partial_conflict_and_uncertainty_keep_distinct_results() {
        let engine = classifier::AssessmentEngine::builtin().unwrap();
        for (effect, completed, replayed, failure, expected) in [
            (Some(EffectStatus::Complete), true, false, None, 0),
            (Some(EffectStatus::None), true, true, None, 0),
            (None, false, false, Some(ErrorCode::Denied), 3),
            (
                Some(EffectStatus::Partial),
                false,
                false,
                Some(ErrorCode::Conflict),
                4,
            ),
            (
                Some(EffectStatus::Unknown),
                false,
                false,
                Some(ErrorCode::Unavailable),
                6,
            ),
        ] {
            let progress = Progress {
                effect,
                completed,
                replayed,
            };
            let facts = progress.facts(
                true,
                completed,
                failure.map(|code| (code, Phase::Materialization)),
                false,
            );
            let result = engine.assess(&facts).unwrap();
            assert_eq!(result.assessment.code, expected);
            assert_eq!(result.effect_status, effect.unwrap_or(EffectStatus::None));
            if failure.is_some() {
                assert_eq!(facts.failures[0].causal_rank, 0);
            }
        }
    }
    #[test]
    fn reporting_failure_preserves_a_completed_producer_and_its_effects() {
        let progress = Progress {
            effect: Some(EffectStatus::Complete),
            completed: true,
            replayed: false,
        };
        let facts = progress.facts(
            true,
            false,
            Some((ErrorCode::Internal, Phase::Reporting)),
            true,
        );
        assert_eq!(facts.completion, CompletionFact::Met);
        let result = classifier::AssessmentEngine::builtin()
            .unwrap()
            .assess(&facts)
            .unwrap();
        assert_eq!(result.assessment.code, 1);
        assert_eq!(result.effect_status, EffectStatus::Complete);
    }
}
