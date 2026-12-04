//! Pure projection of actual environment command responsibility, not authority.
#![cfg_attr(
    not(all(target_os = "linux", feature = "native-local")),
    allow(dead_code)
)]
use migra_contracts::*;
use migra_core::ErrorCode;

#[cfg(all(target_os = "linux", feature = "native-local"))]
pub(crate) fn condition_diagnostic(
    check: &cli::CheckResult,
    reference: &ArtifactRef,
    missing: MissingFactKind,
    publications: &crate::initialization_command::Publications,
) -> Result<CommandDiagnostic, migra_app::foundation::PortError> {
    let mut facts = publications.facts.clone();
    facts.context_slots.insert(
        catalog::ContextSlot::Phase,
        ContextSlotValue::Observed {
            value: Box::new(ContextObservedValue::Phase {
                value: Phase::Observation,
            }),
        },
    );
    let evidence = EvidenceRef {
        artifact: reference.clone(),
        subject: check.code.clone(),
        coverage_digest: reference.digest.clone(),
    };
    facts.evidence_refs.push(evidence.clone());
    let code = if check.status == ConditionStatus::Unsatisfied {
        facts.condition = ConditionKnowledge::Unsatisfied {
            evidence_refs: vec![evidence],
        };
        "migra.condition.unsatisfied"
    } else {
        facts.condition = ConditionKnowledge::Unknown {
            evidence_refs: vec![evidence],
        };
        facts.missing_facts.push(MissingFact {
            kind: missing,
            scope: facts.responsibility.clone(),
        });
        if facts.request.is_none() && missing != MissingFactKind::OriginalRequestMapping {
            facts.missing_facts.push(MissingFact {
                kind: MissingFactKind::OriginalRequestMapping,
                scope: facts.responsibility.clone(),
            });
        }
        "migra.condition.unknown"
    };
    publications
        .catalog
        .issue(diagnostics::DiagnosticEmission {
            code: DiagnosticCode(code.into()),
            parameters: [(
                "condition".into(),
                DiagnosticParameterValue::TextSafe {
                    value: check.code.clone(),
                },
            )]
            .into_iter()
            .collect(),
            severity: Severity::Error,
            phase: Phase::Observation,
            retry: Retry::Never,
            facts,
            path: Location::None,
            related: vec![],
            observation: diagnostics::ObservationContext::OwnedContract,
        })
        .map_err(|_| publications.error(ErrorCode::Internal, "project.condition-diagnostic"))
}

#[cfg(all(target_os = "linux", feature = "native-local"))]
pub(crate) struct OperationContext<'a> {
    pub call: &'a migra_app::foundation::CallContext,
    pub publications: &'a crate::initialization_command::Publications,
    pub progress: &'a mut Progress,
}

#[derive(Default)]
pub(crate) struct Progress {
    pub effect: Option<EffectStatus>,
    pub completed: bool,
    pub replayed: bool,
    pub observing_original: bool,
}
impl Progress {
    #[cfg(all(target_os = "linux", feature = "native-local"))]
    pub fn reporting<'a>(
        &'a mut self,
        call: &'a migra_app::foundation::CallContext,
        publications: &'a crate::initialization_command::Publications,
    ) -> OperationContext<'a> {
        OperationContext {
            call,
            publications,
            progress: self,
        }
    }

    pub fn assess_acceptance(facts: &mut TypedFailureFacts, durable: bool) {
        facts.contract = CompletionContract::Acceptance;
        if facts.effect == EffectStatus::Unknown {
            facts.required_effect = true;
            facts.completion = CompletionFact::Unknown;
        } else {
            facts.required_effect = false;
            facts.completion = if durable {
                CompletionFact::AcceptedDurably
            } else {
                CompletionFact::NotReached
            };
        }
    }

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
            required_effect: mutation && !self.observing_original,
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
    fn detached_acknowledgement_preserves_unresolved_original_effects() {
        let engine = classifier::AssessmentEngine::builtin().unwrap();
        let progress = Progress {
            effect: Some(EffectStatus::Unknown),
            ..Default::default()
        };
        let mut pending = progress.facts(
            true,
            false,
            Some((ErrorCode::Unavailable, Phase::Observation)),
            false,
        );
        Progress::assess_acceptance(&mut pending, false);
        let assessed = engine.assess(&pending).unwrap();
        assert_eq!(assessed.assessment.code, 6);
        assert_eq!(assessed.effect_status, EffectStatus::Unknown);

        let acknowledged = Progress {
            effect: Some(EffectStatus::None),
            completed: true,
            ..Default::default()
        };
        let mut accepted = acknowledged.facts(true, true, None, false);
        Progress::assess_acceptance(&mut accepted, true);
        let assessed = engine.assess(&accepted).unwrap();
        assert_eq!(assessed.assessment.code, 0);
        assert_eq!(assessed.effect_status, EffectStatus::None);
    }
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
                observing_original: false,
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
            observing_original: false,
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
