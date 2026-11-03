use migra_test_support::fixtures::*;

fn record() -> RecordedEvidence {
    RecordedEvidence {
        case_id: LayerCase::Li06,
        suite_revision: "suite-sha-fixed".into(),
        provider_descriptor: "provider-sha-fixed".into(),
        runtime_closure: vec!["runtime-sha-fixed".into()],
        profile: "pg-native-atomic-profile-sha".into(),
        environment_facts: "isolated-environment-sha".into(),
        verification: RecordedVerification::Specification,
        result: RecordedResult::NotRun,
        observed_at: None,
        trace_artifact: None,
        assertions_passed: 0,
        assertions_failed: 0,
        cleanup: None,
        cleanup_evidence: vec![],
        retained_locator: None,
        reason: None,
        unresolved_effect: false,
    }
}

fn validate(record: &RecordedEvidence) -> Result<(), &'static str> {
    if record.suite_revision.is_empty()
        || record.provider_descriptor.is_empty()
        || record.runtime_closure.is_empty()
        || record.runtime_closure.iter().any(String::is_empty)
        || record.profile.is_empty()
        || record.environment_facts.is_empty()
    {
        return Err("incomplete evidence identity");
    }
    if record.result == RecordedResult::NotRun {
        if record.observed_at.is_some()
            || record.trace_artifact.is_some()
            || record.assertions_passed != 0
            || record.assertions_failed != 0
            || record.cleanup.is_some()
            || !record.cleanup_evidence.is_empty()
        {
            return Err("not-run evidence fabricated execution");
        }
        return Ok(());
    }
    if record.result == RecordedResult::Unsupported {
        if record.reason.as_ref().is_none_or(String::is_empty) {
            return Err("unsupported needs scoped reason");
        }
        return Ok(());
    }
    if record.observed_at.as_ref().is_none_or(String::is_empty)
        || record.trace_artifact.as_ref().is_none_or(String::is_empty)
    {
        return Err("execution evidence missing");
    }
    if record.result == RecordedResult::Passed {
        if record.verification == RecordedVerification::Specification {
            return Err("specification cannot claim observed pass");
        }
        if record.assertions_passed == 0 || record.assertions_failed != 0 {
            return Err("assertion evidence missing or failed");
        }
    }
    match record.cleanup {
        Some(RecordedCleanup::Cleaned) => {
            if record.unresolved_effect || record.cleanup_evidence.is_empty() {
                return Err("unresolved effect or cleanup evidence missing");
            }
        }
        Some(RecordedCleanup::Retained) => {
            if record
                .retained_locator
                .as_ref()
                .is_none_or(String::is_empty)
                || record.reason.as_ref().is_none_or(String::is_empty)
            {
                return Err("retained fixture needs locator and reason");
            }
        }
        None => return Err("cleanup decision missing"),
    }
    Ok(())
}

fn reusable(old: &RecordedEvidence, current: &RecordedEvidence) -> bool {
    old.case_id == current.case_id
        && old.suite_revision == current.suite_revision
        && old.provider_descriptor == current.provider_descriptor
        && old.runtime_closure == current.runtime_closure
        && old.profile == current.profile
        && old.environment_facts == current.environment_facts
        && old.verification == current.verification
}

fn provider_pass(record: &RecordedEvidence) -> bool {
    validate(record).is_ok()
        && record.result == RecordedResult::Passed
        && matches!(
            record.verification,
            RecordedVerification::ProviderIntegration | RecordedVerification::NativeProfile
        )
}

#[test]
fn not_run_cannot_contain_time_trace_assertions_or_cleanup() {
    let base = record();
    assert_eq!(validate(&base), Ok(()));
    let mut changed = base.clone();
    changed.observed_at = Some("2026-11-03T00:00:00Z".into());
    assert!(validate(&changed).is_err());
    changed = base.clone();
    changed.trace_artifact = Some("invented-trace".into());
    assert!(validate(&changed).is_err());
    changed = base.clone();
    changed.assertions_passed = 1;
    assert!(validate(&changed).is_err());
    changed = base;
    changed.cleanup = Some(RecordedCleanup::Cleaned);
    assert!(validate(&changed).is_err());
}

#[test]
fn passed_requires_independent_assertions_trace_time_and_cleanup() {
    let mut candidate = record();
    candidate.result = RecordedResult::Passed;
    candidate.verification = RecordedVerification::ProviderIntegration;
    assert!(!provider_pass(&candidate));
    candidate.observed_at = Some("2026-11-03T00:00:00Z".into());
    candidate.trace_artifact = Some("trace-fixed".into());
    candidate.assertions_passed = 3;
    assert!(!provider_pass(&candidate));
    candidate.cleanup = Some(RecordedCleanup::Cleaned);
    candidate.cleanup_evidence = vec!["owned-fixture-cleaned".into()];
    // Validator positive control is synthetic, not evidence that any provider ran.
    assert!(provider_pass(&candidate));
    candidate.assertions_failed = 1;
    assert!(!provider_pass(&candidate));
    candidate.assertions_failed = 0;
    candidate.unresolved_effect = true;
    assert!(!provider_pass(&candidate));
    candidate.cleanup = Some(RecordedCleanup::Retained);
    candidate.retained_locator = Some("isolated-fixture-id".into());
    candidate.reason = Some("unresolved effect requires reconciliation".into());
    assert!(provider_pass(&candidate));
}

#[test]
fn fixture_oracle_pass_cannot_count_as_provider_or_native_verification() {
    let mut evidence = record();
    evidence.result = RecordedResult::Passed;
    evidence.verification = RecordedVerification::FixtureOracle;
    evidence.observed_at = Some("2026-11-03T00:00:00Z".into());
    evidence.trace_artifact = Some("synthetic-trace".into());
    evidence.assertions_passed = 2;
    evidence.cleanup = Some(RecordedCleanup::Cleaned);
    evidence.cleanup_evidence = vec!["pure-values".into()];
    assert_eq!(validate(&evidence), Ok(()));
    assert!(!provider_pass(&evidence));
    evidence.verification = RecordedVerification::Specification;
    assert!(validate(&evidence).is_err());
}

#[test]
fn unsupported_is_scoped_and_never_a_pass() {
    let mut evidence = record();
    evidence.result = RecordedResult::Unsupported;
    assert!(validate(&evidence).is_err());
    evidence.reason =
        Some("atomic effect and receipt share one transaction; use post-commit ACK loss".into());
    assert_eq!(validate(&evidence), Ok(()));
    assert!(!provider_pass(&evidence));
}

#[test]
fn evidence_reuse_checks_each_provider_runtime_profile_and_environment_identity() {
    let base = record();
    assert!(reusable(&base, &base));
    for field in [
        "case",
        "suite",
        "provider",
        "runtime",
        "profile",
        "environment",
        "verification",
    ] {
        let mut changed = base.clone();
        match field {
            "case" => changed.case_id = LayerCase::Li07,
            "suite" => changed.suite_revision = "different-suite".into(),
            "provider" => changed.provider_descriptor = "different-provider".into(),
            "runtime" => changed.runtime_closure = vec!["different-runtime".into()],
            "profile" => changed.profile = "different-profile".into(),
            "environment" => changed.environment_facts = "different-environment".into(),
            "verification" => changed.verification = RecordedVerification::NativeProfile,
            _ => unreachable!(),
        }
        assert!(!reusable(&base, &changed), "{field}");
    }
}

#[test]
fn unknown_effect_cleanup_needs_a_retained_owned_location() {
    let mut evidence = record();
    evidence.result = RecordedResult::Failed;
    evidence.verification = RecordedVerification::ProviderIntegration;
    evidence.observed_at = Some("2026-11-03T00:00:00Z".into());
    evidence.trace_artifact = Some("failure-trace".into());
    evidence.assertions_failed = 1;
    evidence.unresolved_effect = true;
    evidence.cleanup = Some(RecordedCleanup::Cleaned);
    evidence.cleanup_evidence = vec!["claimed-cleanup".into()];
    assert!(validate(&evidence).is_err());
    evidence.cleanup = Some(RecordedCleanup::Retained);
    assert!(validate(&evidence).is_err());
    evidence.retained_locator = Some("owned-resource-id".into());
    evidence.reason = Some("effect unresolved".into());
    assert_eq!(validate(&evidence), Ok(()));
}
