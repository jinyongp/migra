use super::*;
use std::cell::Cell;

fn name(value: &str) -> Name {
    StandardScalars.name(value.into()).unwrap()
}
fn id<T>(value: &str) -> Id<T> {
    StandardScalars.identity(value.into()).unwrap()
}
fn revision() -> Revision {
    StandardScalars.revision("original".into()).unwrap()
}
fn artifact() -> ArtifactRef {
    ArtifactRef {
        kind: name("migra.data"),
        format_revision: StandardScalars.positive_int(1).unwrap(),
        digest: StandardScalars
            .digest(
                name("migra/data/1/jcs-rfc8785-v1"),
                DigestAlgorithm::Sha256,
                [0; 32],
            )
            .unwrap(),
        byte_length: 1,
    }
}
fn context() -> ReportContext {
    ReportContext {
        target: TargetBinding {
            binding: artifact(),
            binding_revision: revision(),
            resource_name: name("db"),
            identity: BindingIdentity::Storage {
                authority: artifact(),
                namespace: name("catalog"),
                revision: revision(),
            },
            profile: RuntimeProfileRef {
                adapter_id: id("adapter"),
                descriptor: artifact(),
                profile_id: id("profile"),
                runtime_manifest: artifact(),
            },
        },
        request_id: id("request-original"),
        meaning_digest: artifact().digest.clone(),
        plan: artifact(),
        attempt: AttemptRef {
            run_id: id("run"),
            activation_id: id("activation"),
            effect_id: id("effect"),
            attempt_id: id("attempt"),
            session_generation: id("session"),
        },
        unit_digest: artifact().digest,
    }
}
fn report(context: &ReportContext) -> DispatchReport {
    DispatchReport {
        attempt: context.attempt.clone(),
        unit_digest: context.unit_digest.clone(),
        stage: DispatchStage::Dispatched,
        effect: EffectOutcome::Committed {
            receipt: artifact(),
        },
        changes: ChangeKnowledge::Complete,
        output: OutputState::NotRequired,
        guard: GuardState::Held {
            session_generation: context.attempt.session_generation.clone(),
            evidence: vec![artifact()],
        },
        continuation: Continuation::NoFurtherDispatch,
        authority_revision: Some(revision()),
        effect_revision: Some(revision()),
        stamp: ObservationStamp {
            observed_at: StandardScalars
                .timestamp("2026-11-04T00:00:00Z".into())
                .unwrap(),
            evidence: vec![artifact()],
        },
        diagnostics: vec![],
        recovery: RecoveryKey {
            target: context.target.clone(),
            request_id: context.request_id.clone(),
            meaning_digest: context.meaning_digest.clone(),
            plan: context.plan.clone(),
            attempt: Some(context.attempt.clone()),
            reservation: None,
        },
    }
}
struct Evidence {
    calls: Cell<usize>,
    authentic: bool,
}
impl ReportEvidenceVerifier for Evidence {
    fn dispatch(&self, _: &ReportContext, _: &DispatchReport) -> Result<(), Diagnostics> {
        self.calls.set(self.calls.get() + 1);
        if self.authentic {
            Ok(())
        } else {
            Err(invalid("The fixture authority rejects this receipt."))
        }
    }
    fn observation(&self, _: &ReportContext, _: &EffectObservation) -> Result<(), Diagnostics> {
        self.calls.set(self.calls.get() + 1);
        if self.authentic {
            Ok(())
        } else {
            Err(invalid("The fixture authority rejects this observation."))
        }
    }
}
fn validator(authentic: bool) -> ExecutionReportValidator<Evidence> {
    ExecutionReportValidator::new(
        Evidence {
            calls: Cell::new(0),
            authentic,
        },
        ReportLimits {
            max_coverage_entries: 16,
            max_evidence: 16,
            max_diagnostics: 16,
        },
    )
}
#[test]
fn committed_missing_output_can_only_recover_output_or_stop_without_rerunning_producer() {
    let context = context();
    let validator = validator(true);
    let mut report = report(&context);
    report.output = OutputState::Unavailable {
        diagnostics: invalid("The original output could not be read."),
    };
    for continuation in [Continuation::RecoverOutput, Continuation::NoFurtherDispatch] {
        report.continuation = continuation;
        validator.dispatch(&context, &report).unwrap();
    }
    report.continuation = Continuation::ExplicitResume;
    assert!(validator.dispatch(&context, &report).is_err());
    assert_eq!(validator.verifier.calls.get(), 2);
    assert!(matches!(report.effect, EffectOutcome::Committed { .. }));
    assert_eq!(report.changes, ChangeKnowledge::Complete);
}
#[test]
fn report_identity_substitution_and_stale_guard_fail_before_evidence_lookup() {
    let context = context();
    let validator = validator(true);
    let mut report = report(&context);
    report.attempt.session_generation = id("different-session");
    assert!(validator.dispatch(&context, &report).is_err());
    report.attempt = context.attempt.clone();
    report.recovery.request_id = id("different-request");
    assert!(validator.dispatch(&context, &report).is_err());
    report.recovery.request_id = context.request_id.clone();
    report.guard = GuardState::Held {
        session_generation: id("different-session"),
        evidence: vec![artifact()],
    };
    assert!(validator.dispatch(&context, &report).is_err());
    assert_eq!(validator.verifier.calls.get(), 0);
}
#[test]
fn dispatch_uncertainty_never_becomes_a_confirmed_outcome_or_no_effect_claim() {
    let context = context();
    let validator = validator(true);
    let mut report = report(&context);
    report.stage = DispatchStage::Unknown;
    assert!(validator.dispatch(&context, &report).is_err());
    report.effect = EffectOutcome::Unknown {
        evidence: vec![artifact()],
    };
    report.changes = ChangeKnowledge::Unknown;
    report.output = OutputState::Unknown { evidence: vec![] };
    report.guard = GuardState::Unknown { evidence: vec![] };
    report.continuation = Continuation::ObserveOriginal;
    validator.dispatch(&context, &report).unwrap();
    assert_eq!(report.changes, ChangeKnowledge::Unknown);
    report.stage = DispatchStage::NotDispatched;
    assert!(validator.dispatch(&context, &report).is_err());
    report.effect = EffectOutcome::NotStarted { evidence: vec![] };
    report.changes = ChangeKnowledge::None;
    report.output = OutputState::NotRequired;
    report.diagnostics = invalid("The provider rejected the unit before dispatch.");
    assert!(validator.dispatch(&context, &report).is_err());
    report.effect = EffectOutcome::NotStarted {
        evidence: vec![artifact()],
    };
    validator.dispatch(&context, &report).unwrap();
}
#[test]
fn receipt_presence_and_rollback_labels_cannot_bypass_actual_evidence_verification() {
    let context = context();
    let validator = validator(false);
    let mut report = report(&context);
    assert!(validator.dispatch(&context, &report).is_err());
    report.effect = EffectOutcome::RolledBack {
        receipt: artifact(),
    };
    report.changes = ChangeKnowledge::None;
    assert!(validator.dispatch(&context, &report).is_err());
    assert_eq!(validator.verifier.calls.get(), 2);
}
#[test]
fn coverage_is_bounded_disjoint_and_does_not_fill_unchecked_entries() {
    let context = context();
    let validator = validator(true);
    let coverage = Coverage {
        requested: vec![name("rows"), name("indexes")],
        checked: vec![name("rows")],
        excluded: vec![],
        unsupported: vec![],
    };
    validator.coverage(&coverage).unwrap();
    assert_eq!(coverage.checked.len(), 1);
    let mut observation = EffectObservation {
        attempt: context.attempt.clone(),
        effect: EffectOutcome::Unknown { evidence: vec![] },
        changes: ChangeKnowledge::Partial,
        output: OutputState::Unknown { evidence: vec![] },
        guard: GuardState::Lost {
            evidence: vec![artifact()],
        },
        authority_revision: None,
        effect_revision: None,
        coverage,
        stamp: report(&context).stamp,
        diagnostics: vec![],
    };
    validator.observation(&context, &observation).unwrap();
    assert_eq!(observation.changes, ChangeKnowledge::Partial);
    observation.coverage.excluded.push(name("rows"));
    assert!(validator.observation(&context, &observation).is_err());
    observation.coverage.excluded = vec![name("unrequested")];
    assert!(validator.observation(&context, &observation).is_err());
    observation.coverage.excluded.clear();
    observation.coverage.requested = vec![name("many"); 17];
    assert_eq!(
        validator.observation(&context, &observation).unwrap_err()[0]
            .code
            .as_str(),
        "migra.input.budget_exceeded"
    );
    assert_eq!(validator.verifier.calls.get(), 1);
}
