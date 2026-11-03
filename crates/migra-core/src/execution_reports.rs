//! Report consistency over the original admitted effect. No observation here
//! dispatches work, retries producers or manufactures no-effect evidence.
use crate::*;
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
#[path = "execution_reports/tests.rs"]
mod tests;

pub struct ReportContext {
    pub target: TargetBinding,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub plan: ArtifactRef,
    pub attempt: AttemptRef,
    pub unit_digest: Digest,
}
/// Trusted fixed-memory evidence verification, not receipt presence checking.
/// Verify actual target/profile receipts, original unit/effect/attempt identity,
/// scope of changes (including rollback/no-effect), output type/visibility and
/// authenticity/freshness. Unknown reports may carry no confirming receipt.
/// No default implementation accepts caller-authored report claims.
pub trait ReportEvidenceVerifier {
    fn dispatch(&self, context: &ReportContext, report: &DispatchReport)
    -> Result<(), Diagnostics>;
    fn observation(
        &self,
        context: &ReportContext,
        report: &EffectObservation,
    ) -> Result<(), Diagnostics>;
}
pub struct ReportLimits {
    pub max_coverage_entries: usize,
    pub max_evidence: usize,
    pub max_diagnostics: usize,
}
pub struct ExecutionReportValidator<V> {
    verifier: V,
    limits: ReportLimits,
}
fn invalid(message: &str) -> Diagnostics {
    diagnostic("migra.input.invalid_value", message)
}
fn exhausted(message: &str) -> Diagnostics {
    diagnostic("migra.input.budget_exceeded", message)
}
fn diagnostic(code: &str, message: &str) -> Diagnostics {
    vec![Diagnostic {
        code: StandardScalars.name(code.into()).unwrap(),
        severity: Severity::Error,
        message: message.into(),
        path: Location::None,
        related: vec![],
        redacted_details: BTreeMap::new(),
    }]
}
impl<V> ExecutionReportValidator<V> {
    pub fn new(verifier: V, limits: ReportLimits) -> Self {
        Self { verifier, limits }
    }
    /// This validates declared partition consistency, not whether a provider
    /// really checked an object or whether that coverage satisfies a request.
    pub fn coverage(&self, value: &Coverage) -> Result<(), Diagnostics> {
        let total = value
            .requested
            .len()
            .checked_add(value.checked.len())
            .and_then(|n| n.checked_add(value.excluded.len()))
            .and_then(|n| n.checked_add(value.unsupported.len()));
        if total.is_none_or(|n| n > self.limits.max_coverage_entries) {
            return Err(exhausted("Coverage exceeds its declared entry budget."));
        }
        let requested: BTreeSet<_> = value.requested.iter().collect();
        if requested.len() != value.requested.len() {
            return Err(invalid("Requested coverage contains duplicate names."));
        }
        let mut classified = BTreeSet::new();
        for name in value
            .checked
            .iter()
            .chain(&value.excluded)
            .chain(&value.unsupported)
        {
            if !requested.contains(name) || !classified.insert(name) {
                return Err(invalid(
                    "Coverage categories must be disjoint subsets of the requested names.",
                ));
            }
        }
        // Unclassified requested entries stay unclassified; no checked status
        // is inferred from absence in excluded/unsupported.
        Ok(())
    }
    fn common(
        &self,
        effect: &EffectOutcome,
        output: &OutputState,
        guard: &GuardState,
        stamp: &ObservationStamp,
        diagnostics: &Diagnostics,
    ) -> Result<(), Diagnostics> {
        let effect_refs = match effect {
            EffectOutcome::NotStarted { evidence } | EffectOutcome::Unknown { evidence } => {
                evidence.len()
            }
            EffectOutcome::Running { job } => usize::from(job.is_some()),
            _ => 1,
        };
        let output_refs = match output {
            OutputState::Available { .. } => 1,
            OutputState::Unknown { evidence } => evidence.len(),
            _ => 0,
        };
        let guard_refs = match guard {
            GuardState::Held { evidence, .. }
            | GuardState::Lost { evidence }
            | GuardState::Unknown { evidence } => evidence.len(),
        };
        let total = effect_refs
            .checked_add(output_refs)
            .and_then(|n| n.checked_add(guard_refs))
            .and_then(|n| n.checked_add(stamp.evidence.len()));
        let mut diagnostic_count = diagnostics.len();
        for extra in [
            match effect {
                EffectOutcome::Failed { diagnostics, .. } => diagnostics.len(),
                _ => 0,
            },
            match output {
                OutputState::Unavailable { diagnostics } => diagnostics.len(),
                _ => 0,
            },
        ] {
            diagnostic_count = diagnostic_count
                .checked_add(extra)
                .ok_or_else(|| exhausted("Report diagnostics exceed their budget."))?;
        }
        if total.is_none_or(|n| n > self.limits.max_evidence)
            || diagnostic_count > self.limits.max_diagnostics
        {
            return Err(exhausted(
                "Report evidence or diagnostics exceed their declared budget.",
            ));
        }
        if matches!(effect, EffectOutcome::NotStarted { evidence } if evidence.is_empty()) {
            return Err(invalid(
                "NotStarted requires actual evidence of the pre-effect boundary.",
            ));
        }
        if matches!(effect, EffectOutcome::Failed { diagnostics, .. } if !diagnostics.iter().any(|d| d.severity == Severity::Error))
        {
            return Err(invalid(
                "A confirmed failed effect requires its failure diagnostic.",
            ));
        }
        Ok(())
    }
    fn guard_attempt(&self, guard: &GuardState, attempt: &AttemptRef) -> Result<(), Diagnostics> {
        if matches!(guard, GuardState::Held { session_generation, evidence } if *session_generation != attempt.session_generation || evidence.is_empty())
        {
            return Err(invalid(
                "A held guard requires evidence for the original session generation.",
            ));
        }
        Ok(())
    }
}
impl<V: ReportEvidenceVerifier> ExecutionReportValidator<V> {
    pub fn dispatch(
        &self,
        context: &ReportContext,
        report: &DispatchReport,
    ) -> Result<(), Diagnostics> {
        self.common(
            &report.effect,
            &report.output,
            &report.guard,
            &report.stamp,
            &report.diagnostics,
        )?;
        if report.attempt != context.attempt
            || report.unit_digest != context.unit_digest
            || report.recovery.target != context.target
            || report.recovery.request_id != context.request_id
            || report.recovery.meaning_digest != context.meaning_digest
            || report.recovery.plan != context.plan
            || report.recovery.attempt.as_ref() != Some(&context.attempt)
        {
            return Err(invalid(
                "The report must retain the original target, request, meaning, plan, unit and attempt.",
            ));
        }
        self.guard_attempt(&report.guard, &report.attempt)?;
        match report.stage {
            DispatchStage::NotDispatched
                if !matches!(report.effect, EffectOutcome::NotStarted { .. })
                    || report.changes != ChangeKnowledge::None
                    || !matches!(report.output, OutputState::NotRequired)
                    || !report
                        .diagnostics
                        .iter()
                        .any(|d| d.severity == Severity::Error) =>
            {
                return Err(invalid(
                    "NotDispatched requires a pre-dispatch rejection, NotStarted evidence, no unit changes and no output.",
                ));
            }
            DispatchStage::Unknown if !matches!(report.effect, EffectOutcome::Unknown { .. }) => {
                return Err(invalid(
                    "Unknown dispatch cannot invent a confirmed effect outcome.",
                ));
            }
            _ => {}
        }
        if matches!(report.effect, EffectOutcome::Committed { .. })
            && matches!(report.output, OutputState::Unavailable { .. })
            && !matches!(
                report.continuation,
                Continuation::RecoverOutput | Continuation::NoFurtherDispatch
            )
        {
            return Err(invalid(
                "A committed producer with unavailable output must recover output or stop further dispatch.",
            ));
        }
        self.verifier.dispatch(context, report)
    }
    pub fn observation(
        &self,
        context: &ReportContext,
        report: &EffectObservation,
    ) -> Result<(), Diagnostics> {
        self.common(
            &report.effect,
            &report.output,
            &report.guard,
            &report.stamp,
            &report.diagnostics,
        )?;
        self.coverage(&report.coverage)?;
        if report.attempt != context.attempt {
            return Err(invalid(
                "An observation must refer to the original effect attempt and generation.",
            ));
        }
        self.guard_attempt(&report.guard, &report.attempt)?;
        self.verifier.observation(context, report)
    }
}
