//! Pure projection of the initializer's observed responsibility. These facts
//! classify output; they do not grant authority or prove a native transition.
use migra_contracts::*;
use migra_core::ErrorCode;

#[cfg_attr(
    not(all(target_os = "linux", feature = "native-local")),
    allow(dead_code)
)]
pub(crate) enum InitializationKnowledge {
    Completed { original_replay: bool },
    StoppedBeforeEffects { cause: ErrorCode },
    Unresolved,
}
#[cfg_attr(
    not(all(target_os = "linux", feature = "native-local")),
    allow(dead_code)
)]
impl InitializationKnowledge {
    pub fn facts(self, reporting_failed: bool) -> TypedFailureFacts {
        let failure = |basis, category, phase, causal_rank| TypedFailureFact {
            basis,
            category,
            phase,
            causal_rank,
            obligation: FailureObligation::Contract,
        };
        let (completion, effect, effect_resolution, same_request_verified, mut failures) =
            match self {
                Self::Completed { original_replay } => (
                    CompletionFact::Met,
                    if original_replay {
                        EffectStatus::None
                    } else {
                        EffectStatus::Complete
                    },
                    EffectResolution::Confirmed,
                    original_replay,
                    vec![],
                ),
                Self::StoppedBeforeEffects { cause } => {
                    let (basis, category) = match cause {
                        ErrorCode::InvalidInput => {
                            (FailureBasis::InvalidInput, FailureCategory::Input)
                        }
                        ErrorCode::Unsupported => {
                            (FailureBasis::Unsupported, FailureCategory::Unsupported)
                        }
                        ErrorCode::Denied => {
                            (FailureBasis::AuthorityDenied, FailureCategory::Authority)
                        }
                        ErrorCode::Conflict => {
                            (FailureBasis::StateConflict, FailureCategory::Conflict)
                        }
                        ErrorCode::Internal => {
                            (FailureBasis::InternalFailure, FailureCategory::Internal)
                        }
                        _ => (
                            FailureBasis::UnavailableDependency,
                            FailureCategory::Dependency,
                        ),
                    };
                    (
                        CompletionFact::NotReached,
                        EffectStatus::None,
                        EffectResolution::NotApplicable,
                        false,
                        vec![failure(basis, category, Phase::BeforeDispatch, 0)],
                    )
                }
                Self::Unresolved => (
                    CompletionFact::Unknown,
                    EffectStatus::Unknown,
                    EffectResolution::Unresolved,
                    false,
                    vec![failure(
                        FailureBasis::UnknownEffect,
                        FailureCategory::Unknown,
                        Phase::Materialization,
                        0,
                    )],
                ),
            };
        if reporting_failed {
            failures.push(failure(
                FailureBasis::ReportingFailure,
                FailureCategory::Internal,
                Phase::Reporting,
                1,
            ));
        }
        TypedFailureFacts {
            contract: CompletionContract::Mutation,
            completion,
            dispatch: DispatchStage::NotApplicable,
            effect,
            effect_resolution,
            condition: ConditionStatus::NotChecked,
            output: OutputKnowledge::Available,
            required_effect: true,
            required_condition: false,
            required_completion: false,
            same_request_verified,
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
    fn source_admission_failure_and_unknown_mutation_have_distinct_process_results() {
        let engine = classifier::AssessmentEngine::builtin().unwrap();
        for (cause, expected) in [
            (ErrorCode::InvalidInput, 2),
            (ErrorCode::Unsupported, 2),
            (ErrorCode::Denied, 3),
            (ErrorCode::Conflict, 4),
            (ErrorCode::Unavailable, 8),
            (ErrorCode::Internal, 1),
        ] {
            let facts = InitializationKnowledge::StoppedBeforeEffects { cause }.facts(false);
            let result = engine.assess(&facts).unwrap();
            assert_eq!(result.assessment.code, expected);
            assert_eq!(result.effect_status, EffectStatus::None);
        }
        for reporting_failed in [false, true] {
            let result = engine
                .assess(&InitializationKnowledge::Unresolved.facts(reporting_failed))
                .unwrap();
            assert_eq!(result.assessment.code, 6);
            assert_eq!(result.effect_status, EffectStatus::Unknown);
        }
    }
    #[test]
    fn reporting_failure_preserves_completed_effect_and_primary_failure() {
        let engine = classifier::AssessmentEngine::builtin().unwrap();
        for original_replay in [false, true] {
            for reporting_failed in [false, true] {
                let facts =
                    InitializationKnowledge::Completed { original_replay }.facts(reporting_failed);
                let result = engine.assess(&facts).unwrap();
                assert_eq!(result.assessment.code, if reporting_failed { 1 } else { 0 });
                assert_eq!(
                    result.effect_status,
                    if original_replay {
                        EffectStatus::None
                    } else {
                        EffectStatus::Complete
                    }
                );
                assert_eq!(facts.completion, CompletionFact::Met);
            }
        }
        let result = engine
            .assess(
                &InitializationKnowledge::StoppedBeforeEffects {
                    cause: ErrorCode::Denied,
                }
                .facts(true),
            )
            .unwrap();
        assert_eq!(result.assessment.code, 3);
    }
}
