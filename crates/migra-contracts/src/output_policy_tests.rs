use super::*;
fn corpus() -> OutputCaseCorpus {
    serde_json::from_str(include_str!("../fixtures/output-cases.json")).unwrap()
}
fn policy() -> OutputPolicy {
    #[derive(serde::Deserialize)]
    struct Image {
        output: OutputPolicy,
    }
    serde_json::from_str::<Image>(include_str!("../catalog/registry.json"))
        .unwrap()
        .output
}
#[test]
fn actual_engine_matches_every_independent_output_case_without_provider_claims() {
    let engine = OutputPolicyEngine::builtin().unwrap();
    let corpus = corpus();
    assert!(!corpus.provider_verified);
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
fn input_unavailability_keeps_each_nonzero_assessment_and_never_authorizes_dispatch() {
    let engine = OutputPolicyEngine::builtin().unwrap();
    let mut facts = corpus().profiles["input_denied_json"].clone();
    for code in 1..=8 {
        facts.assessed_exit = code;
        let result = engine.assess(&facts).unwrap();
        assert_eq!(result.exit, OutputExitExpectation::Assessed { code });
        assert_eq!(result.dispatch, OutputDispatchPolicy::Forbidden);
        facts.stdout = StdoutState::FailedAfterPrefix;
        let broken = engine.assess(&facts).unwrap();
        assert_eq!(broken.exit, OutputExitExpectation::Assessed { code });
        assert_eq!(broken.final_envelope, EnvelopeDisposition::NeverAppend);
        facts.stdout = StdoutState::Available;
    }
    facts.assessed_exit = 0;
    assert!(engine.assess(&facts).is_err());
    facts.assessed_exit = 8;
    facts.effect_status = EffectStatus::Unknown;
    assert!(engine.assess(&facts).is_err());
}
#[test]
fn only_original_complete_cursors_survive_and_admission_cannot_claim_stream_progress() {
    let engine = OutputPolicyEngine::builtin().unwrap();
    let mut facts = corpus().profiles["stream_partial"].clone();
    let original = facts.last_complete_event_cursor.clone();
    let partial = facts.incomplete_event_cursor.clone();
    assert_eq!(engine.assess(&facts).unwrap().recovery_cursor, original);
    assert_ne!(original, partial);
    facts.input = OutputInputState::Unavailable;
    facts.assessed_exit = 8;
    assert!(engine.assess(&facts).is_err());
    facts.input = OutputInputState::Parsed;
    facts.incomplete_event_cursor = original;
    assert!(engine.assess(&facts).is_err());
}
#[test]
fn unsafe_policy_cannot_append_after_sink_failure_redispatch_or_weaken_fixed_precedence() {
    let mut changed = policy();
    changed
        .rules
        .iter_mut()
        .find(|r| r.key == OutputRuleKey::StdoutFailedAfterPrefix)
        .unwrap()
        .final_envelope = FinalEnvelopePolicy::ByMode;
    assert!(OutputPolicyEngine::new(changed).is_err());
    let mut changed = policy();
    changed
        .rules
        .iter_mut()
        .find(|r| r.key == OutputRuleKey::UnavailableInput)
        .unwrap()
        .exit = OutputExitPolicy::InputRejected;
    assert!(OutputPolicyEngine::new(changed).is_err());
    let mut changed = policy();
    changed.priority.swap(0, 9);
    assert!(OutputPolicyEngine::new(changed).is_err());
}
