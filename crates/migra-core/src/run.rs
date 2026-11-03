use crate::*;
use std::collections::{BTreeMap, BTreeSet};

/// Pure transitions; durable storage must CAS `expected_revision` and supply the
/// next opaque revision. A proposed delta does not prove that CAS committed.
#[derive(Clone, Copy, Debug, Default)]
pub struct StandardRunSemantics;

fn violation(code: DomainViolationCode, message: &str) -> DomainViolation {
    DomainViolation {
        code,
        diagnostics: vec![Diagnostic {
            code: StandardScalars
                .name(
                    match code {
                        DomainViolationCode::StaleRevision => "migra.conflict.revision_conflict",
                        _ => "migra.input.invalid_value",
                    }
                    .into(),
                )
                .unwrap(),
            severity: Severity::Error,
            message: message.into(),
            path: Location::None,
            related: vec![],
            redacted_details: BTreeMap::new(),
        }],
    }
}

fn reject(message: &str) -> DomainViolation {
    violation(DomainViolationCode::InvalidTransition, message)
}

fn terminal(value: CompletionKnowledge) -> bool {
    matches!(
        value,
        CompletionKnowledge::Committed
            | CompletionKnowledge::RolledBack
            | CompletionKnowledge::FailedConfirmed
            | CompletionKnowledge::StateSatisfied
    )
}

fn unresolved(effect: &EffectState) -> bool {
    effect.dispatch == DispatchKnowledge::Unknown
        || effect.completion == CompletionKnowledge::Unknown
        || effect.changes == ChangeKnowledge::Unknown
}

fn effect_mut<'a>(
    run: &'a mut RunState,
    id: &EffectId,
) -> Result<&'a mut EffectState, DomainViolation> {
    run.effects
        .iter_mut()
        .find(|e| e.effect_id == *id)
        .ok_or_else(|| reject("The original effect does not belong to this run."))
}

fn attempt_mut<'a>(
    effect: &'a mut EffectState,
    id: &AttemptId,
    generation: Option<&SessionGeneration>,
) -> Result<&'a mut AttemptState, DomainViolation> {
    // A stale control must never silently attach to the current session.
    let attempt = effect
        .attempts
        .last_mut()
        .filter(|a| a.attempt_id == *id)
        .ok_or_else(|| reject("The attempt is not the current original attempt."))?;
    if generation.is_some_and(|g| *g != attempt.generation) {
        return Err(reject(
            "The session generation does not match the original attempt.",
        ));
    }
    Ok(attempt)
}

fn evidence_present(evidence: &[Evidence]) -> Result<(), DomainViolation> {
    if evidence.is_empty() {
        return Err(reject("A confirmed observation requires evidence."));
    }
    Ok(())
}

impl StandardRunSemantics {
    pub fn admitted(
        &self,
        run_id: RunId,
        plan: ArtifactRef,
        revision: Revision,
    ) -> Validated<RunState> {
        Validated::checked(RunState {
            run_id,
            plan,
            revision,
            effects: vec![],
            conditions: BTreeMap::new(),
            admission: AdmissionKnowledge::Admitted,
            recovery_owner: None,
            stop_new_dispatch: false,
        })
    }

    /// Stamp a validated proposal with the revision returned by the storage CAS.
    /// This preserves semantic validation; it is not a storage acknowledgement.
    pub fn advance(
        &self,
        delta: Validated<StateDelta>,
        revision: Revision,
    ) -> Result<Validated<RunState>, DomainViolation> {
        let mut delta = delta.into_inner();
        if revision == delta.expected_revision {
            return Err(reject(
                "A state transition requires a fresh storage revision.",
            ));
        }
        delta.next.revision = revision;
        Ok(Validated::checked(delta.next))
    }
}

impl RunSemantics for StandardRunSemantics {
    fn reduce_run(
        &self,
        current: &Validated<RunState>,
        event: TransitionEvent,
    ) -> Result<Validated<StateDelta>, DomainViolation> {
        let expected_revision = match &event {
            TransitionEvent::Prepare {
                expected_revision, ..
            }
            | TransitionEvent::DispatchIntent {
                expected_revision, ..
            }
            | TransitionEvent::Observe {
                expected_revision, ..
            }
            | TransitionEvent::StoreOutput {
                expected_revision, ..
            }
            | TransitionEvent::RequestCancel {
                expected_revision, ..
            }
            | TransitionEvent::CloseAttempt {
                expected_revision, ..
            }
            | TransitionEvent::ReconcileBoundary {
                expected_revision, ..
            }
            | TransitionEvent::RecoveryClaim {
                expected_revision, ..
            }
            | TransitionEvent::RecoveryRelease {
                expected_revision, ..
            } => expected_revision.clone(),
        };
        let original = current.get();
        if expected_revision != original.revision {
            return Err(violation(
                DomainViolationCode::StaleRevision,
                "The run revision changed.",
            ));
        }
        let mut next = original.clone();
        let mut changed_effects = BTreeSet::new();
        let mut required_evidence = vec![];
        match event {
            TransitionEvent::Prepare {
                effect, attempt, ..
            } => {
                if next.admission != AdmissionKnowledge::Admitted
                    || next.stop_new_dispatch
                    || next.recovery_owner.is_some()
                {
                    return Err(reject(
                        "Admission, dispatch or recovery ownership blocks a new attempt.",
                    ));
                }
                if attempt.status != AttemptStatus::Prepared
                    || attempt.cancel != CancelKnowledge::None
                    || attempt.dispatch_fenced
                {
                    return Err(reject("A new attempt must be prepared and unfenced."));
                }
                if next
                    .effects
                    .iter()
                    .flat_map(|e| &e.attempts)
                    .any(|a| a.attempt_id == attempt.attempt_id)
                {
                    return Err(reject("An attempt identity must be fresh."));
                }
                changed_effects.insert(effect.effect_id.clone());
                if let Some(old) = next
                    .effects
                    .iter_mut()
                    .find(|e| e.effect_id == effect.effect_id)
                {
                    if old
                        .attempts
                        .iter()
                        .any(|a| a.generation == attempt.generation)
                    {
                        return Err(reject(
                            "A retried effect requires a fresh session generation.",
                        ));
                    }
                    if old.step != effect.step || old.iteration_key != effect.iteration_key {
                        return Err(reject(
                            "Retry cannot change original effect identity or iteration.",
                        ));
                    }
                    if old.recovery != RecoveryState::Open
                        || unresolved(old)
                        || !(matches!(
                            old.completion,
                            CompletionKnowledge::RolledBack | CompletionKnowledge::FailedConfirmed
                        ) || (old.completion == CompletionKnowledge::Pending
                            && old.dispatch == DispatchKnowledge::NotStarted))
                        || old.changes != ChangeKnowledge::None
                        || old
                            .attempts
                            .iter()
                            .any(|a| a.status != AttemptStatus::Closed)
                    {
                        return Err(reject(
                            "The original effect must be safely reconciled before another attempt.",
                        ));
                    }
                    // Retain all observations and original identities; callers
                    // cannot replace history by supplying a clean effect.
                    old.attempts.push(*attempt);
                    old.dispatch = DispatchKnowledge::NotStarted;
                    old.completion = CompletionKnowledge::Pending;
                } else {
                    if effect.dispatch != DispatchKnowledge::NotStarted
                        || effect.completion != CompletionKnowledge::Pending
                        || effect.changes != ChangeKnowledge::None
                        || !effect.attempts.is_empty()
                        || !effect.evidence.is_empty()
                        || effect.recovery != RecoveryState::Open
                        || !matches!(
                            effect.output,
                            OutputKnowledge::NotRequired | OutputKnowledge::Unknown
                        )
                        || next.effects.iter().any(|e| {
                            e.step == effect.step && e.iteration_key == effect.iteration_key
                        })
                    {
                        return Err(reject(
                            "A new effect must be pending with no fabricated history or output.",
                        ));
                    }
                    let mut effect = *effect;
                    effect.attempts.push(*attempt);
                    next.effects.push(effect);
                }
            }
            TransitionEvent::DispatchIntent {
                effect_id,
                attempt_id,
                ..
            } => {
                if next.admission != AdmissionKnowledge::Admitted
                    || next.stop_new_dispatch
                    || next.recovery_owner.is_some()
                {
                    return Err(reject("The run does not permit dispatch."));
                }
                let effect = effect_mut(&mut next, &effect_id)?;
                if effect.recovery != RecoveryState::Open
                    || effect.dispatch != DispatchKnowledge::NotStarted
                {
                    return Err(reject("Dispatch requires an original pending effect."));
                }
                let attempt = attempt_mut(effect, &attempt_id, None)?;
                if attempt.status != AttemptStatus::Prepared
                    || attempt.dispatch_fenced
                    || attempt.cancel != CancelKnowledge::None
                {
                    return Err(reject(
                        "The attempt is not prepared or has a cancellation fence.",
                    ));
                }
                attempt.status = AttemptStatus::Dispatched;
                // Persist uncertainty BEFORE transmitting to the provider.
                effect.dispatch = DispatchKnowledge::Unknown;
                effect.completion = CompletionKnowledge::Unknown;
                effect.changes = ChangeKnowledge::Unknown;
                effect.recovery = RecoveryState::ReconcileRequired;
                changed_effects.insert(effect_id);
            }
            TransitionEvent::Observe { fact, .. } => {
                let effect = effect_mut(&mut next, &fact.effect_id)?;
                let attempt = attempt_mut(effect, &fact.attempt_id, Some(&fact.generation))?;
                if attempt.status == AttemptStatus::Prepared {
                    return Err(reject("No dispatch intent exists for this observation."));
                }
                if terminal(fact.completion) || fact.dispatch == DispatchKnowledge::Sent {
                    evidence_present(&fact.evidence)?;
                }
                if fact.dispatch == DispatchKnowledge::NotStarted
                    && fact.changes != ChangeKnowledge::None
                {
                    return Err(reject("An undispatched effect cannot have changes."));
                }
                if matches!(fact.completion, CompletionKnowledge::RolledBack)
                    && fact.changes != ChangeKnowledge::None
                {
                    return Err(reject(
                        "A confirmed rollback cannot claim surviving changes.",
                    ));
                }
                if fact.completion == CompletionKnowledge::Committed
                    && fact.dispatch != DispatchKnowledge::Sent
                {
                    return Err(reject("A confirmed commit requires confirmed dispatch."));
                }
                if matches!(fact.output, OutputKnowledge::Available { .. })
                    && !terminal(fact.completion)
                {
                    return Err(reject(
                        "Output cannot become available before confirmed completion.",
                    ));
                }
                if let OutputKnowledge::Available { values } = &fact.output {
                    if values.is_empty()
                        || !matches!(
                            fact.completion,
                            CompletionKnowledge::Committed | CompletionKnowledge::StateSatisfied
                        )
                        || values.iter().any(|v| {
                            v.step != effect.step
                                || v.iteration_key != effect.iteration_key
                                || v.visibility != OutputVisibility::Committed
                                || v.evidence.is_empty()
                        })
                    {
                        return Err(reject(
                            "Output must be visible from the original completed producer.",
                        ));
                    }
                    if let OutputKnowledge::Available { values: old } = &effect.output {
                        if old != values {
                            return Err(reject("An observation cannot replace committed output."));
                        }
                    }
                }
                let contradictory = terminal(effect.completion)
                    && terminal(fact.completion)
                    && effect.completion != fact.completion;
                let forget_terminal = terminal(effect.completion) && !terminal(fact.completion);
                required_evidence.extend(fact.evidence.iter().map(|e| e.artifact.clone()));
                effect.evidence.extend(fact.evidence);
                if contradictory {
                    effect.completion = CompletionKnowledge::Unknown;
                    effect.changes = ChangeKnowledge::Unknown;
                    effect.recovery = RecoveryState::ReconcileRequired;
                } else if !forget_terminal {
                    effect.dispatch = fact.dispatch;
                    effect.completion = fact.completion;
                    effect.changes = fact.changes;
                    if !matches!(effect.output, OutputKnowledge::Available { .. })
                        && !matches!(fact.output, OutputKnowledge::Unknown)
                    {
                        effect.output = fact.output;
                    }
                    // Settling a receipt does not prove the original writer or
                    // session guard stopped; only reconciliation clears that.
                    if effect.dispatch == DispatchKnowledge::Unknown
                        || effect.completion == CompletionKnowledge::Unknown
                        || effect.changes == ChangeKnowledge::Unknown
                    {
                        effect.recovery = RecoveryState::ReconcileRequired;
                    }
                }
                changed_effects.insert(fact.effect_id);
            }
            TransitionEvent::StoreOutput {
                effect_id,
                values,
                evidence,
                ..
            } => {
                evidence_present(&evidence)?;
                if values.is_empty() {
                    return Err(reject(
                        "Available output must contain an original producer value.",
                    ));
                }
                let effect = effect_mut(&mut next, &effect_id)?;
                if !matches!(
                    effect.completion,
                    CompletionKnowledge::Committed | CompletionKnowledge::StateSatisfied
                ) {
                    return Err(reject(
                        "Output recovery cannot manufacture producer completion.",
                    ));
                }
                if values.iter().any(|v| {
                    v.step != effect.step
                        || v.iteration_key != effect.iteration_key
                        || v.visibility != OutputVisibility::Committed
                        || v.evidence.is_empty()
                }) {
                    return Err(reject(
                        "Recovered output must belong to the original committed producer.",
                    ));
                }
                if let OutputKnowledge::Available { values: old } = &effect.output {
                    if *old != values {
                        return Err(reject("Recovered output contradicts existing output."));
                    }
                }
                required_evidence.extend(evidence.iter().map(|e| e.artifact.clone()));
                effect.evidence.extend(evidence);
                effect.output = OutputKnowledge::Available { values };
                changed_effects.insert(effect_id);
            }
            TransitionEvent::RequestCancel {
                effect_id,
                attempt_id,
                generation,
                transmitted,
                evidence,
                ..
            } => {
                let effect = effect_mut(&mut next, &effect_id)?;
                let attempt = attempt_mut(effect, &attempt_id, Some(&generation))?;
                if attempt.status == AttemptStatus::Closed {
                    return Err(reject("A closed attempt cannot receive a cancellation."));
                }
                attempt.dispatch_fenced = true;
                attempt.cancel = match (attempt.cancel, transmitted) {
                    (CancelKnowledge::None | CancelKnowledge::Requested, true) => {
                        CancelKnowledge::Attempted
                    }
                    (CancelKnowledge::None, false) => CancelKnowledge::Requested,
                    (existing, _) => existing,
                };
                required_evidence.extend(evidence.iter().map(|e| e.artifact.clone()));
                effect.evidence.extend(evidence);
                // A cancel acknowledgement proves neither rollback nor commit.
                next.stop_new_dispatch = true;
                changed_effects.insert(effect_id);
            }
            TransitionEvent::CloseAttempt {
                effect_id,
                attempt_id,
                generation,
                resource_state,
                evidence,
                ..
            } => {
                let effect = effect_mut(&mut next, &effect_id)?;
                let attempt = attempt_mut(effect, &attempt_id, Some(&generation))?;
                if resource_state == ResourceState::Released {
                    evidence_present(&evidence)?;
                }
                let already_closed = attempt.status == AttemptStatus::Closed;
                attempt.status = if already_closed || resource_state == ResourceState::Released {
                    AttemptStatus::Closed
                } else {
                    AttemptStatus::Unknown
                };
                attempt.dispatch_fenced = true;
                required_evidence.extend(evidence.iter().map(|e| e.artifact.clone()));
                effect.evidence.extend(evidence);
                if !already_closed && resource_state == ResourceState::Unknown {
                    effect.recovery = RecoveryState::ReconcileRequired;
                }
                changed_effects.insert(effect_id);
            }
            TransitionEvent::ReconcileBoundary {
                effect_id,
                evidence,
                original_writer_stopped,
                original_guard_released,
                current_preconditions,
                ..
            } => {
                evidence_present(&evidence)?;
                if !original_writer_stopped || !original_guard_released {
                    return Err(reject(
                        "Reconciliation requires the original writer stopped and guard released.",
                    ));
                }
                let effect = effect_mut(&mut next, &effect_id)?;
                if effect
                    .attempts
                    .iter()
                    .any(|a| a.status != AttemptStatus::Closed)
                {
                    return Err(reject("The original attempts have not been safely closed."));
                }
                required_evidence.extend(evidence.iter().map(|e| e.artifact.clone()));
                effect.evidence.extend(evidence);
                effect.recovery = match current_preconditions {
                    Condition::Satisfied { evidence }
                        if !evidence.is_empty()
                            && effect.completion != CompletionKnowledge::Unknown
                            && effect.changes != ChangeKnowledge::Unknown
                            && (terminal(effect.completion)
                                || (effect.completion == CompletionKnowledge::Pending
                                    && effect.dispatch == DispatchKnowledge::NotStarted)) =>
                    {
                        RecoveryState::Open
                    }
                    Condition::Unsatisfied { .. } => RecoveryState::ResumeForbidden,
                    _ => RecoveryState::ReconcileRequired,
                };
                changed_effects.insert(effect_id);
            }
            TransitionEvent::RecoveryClaim { owner, .. } => {
                if next
                    .recovery_owner
                    .as_ref()
                    .is_some_and(|old| *old != owner)
                {
                    return Err(reject("Another recovery run owns this original run."));
                }
                next.recovery_owner = Some(owner);
                next.stop_new_dispatch = true;
            }
            TransitionEvent::RecoveryRelease {
                owner,
                resume_allowed,
                evidence,
                ..
            } => {
                if next.recovery_owner != Some(owner) {
                    return Err(reject(
                        "Only the current recovery owner may release ownership.",
                    ));
                }
                evidence_present(&evidence)?;
                if resume_allowed
                    && next.effects.iter().any(|e| {
                        unresolved(e)
                            || e.recovery != RecoveryState::Open
                            || e.attempts.iter().any(|a| a.status != AttemptStatus::Closed)
                    })
                {
                    return Err(reject(
                        "Unresolved original effects prevent resuming the run.",
                    ));
                }
                required_evidence.extend(evidence.iter().map(|e| e.artifact.clone()));
                next.recovery_owner = None;
                next.stop_new_dispatch = !resume_allowed;
            }
        }
        Ok(Validated::checked(StateDelta {
            expected_revision,
            next,
            changed_effects,
            required_evidence,
        }))
    }

    fn assess_run(
        &self,
        recipe: &Validated<RecipeIr>,
        state: &Validated<RunState>,
    ) -> Result<RunAssessment, DomainViolation> {
        let state = state.get();
        let unknown =
            state.admission == AdmissionKnowledge::Unknown || state.effects.iter().any(unresolved);
        let effect = if unknown {
            EffectAssessment::Unknown
        } else if state.effects.is_empty() {
            if recipe.get().steps.is_empty() {
                EffectAssessment::None
            } else {
                EffectAssessment::NotStarted
            }
        } else if state
            .effects
            .iter()
            .all(|e| e.changes == ChangeKnowledge::Complete)
        {
            EffectAssessment::Complete
        } else if state.effects.iter().any(|e| {
            matches!(
                e.changes,
                ChangeKnowledge::Partial | ChangeKnowledge::Complete
            )
        }) {
            EffectAssessment::Partial
        } else {
            EffectAssessment::None
        };
        let condition = if state
            .conditions
            .values()
            .any(|c| matches!(c, Condition::Unknown { .. }))
        {
            ConditionAssessment::Unknown
        } else if state
            .conditions
            .values()
            .any(|c| matches!(c, Condition::Unsatisfied { .. }))
        {
            ConditionAssessment::Unsatisfied
        } else if state.conditions.is_empty()
            || state
                .conditions
                .values()
                .any(|c| matches!(c, Condition::NotChecked { .. }))
        {
            ConditionAssessment::NotChecked
        } else {
            ConditionAssessment::Satisfied
        };
        let recipe = recipe.get();
        let required_paths: BTreeSet<StepPath> = recipe
            .steps
            .iter()
            .map(|step| {
                let header = match step {
                    Step::Invoke(v) => &v.header,
                    Step::Assert(v) => &v.header,
                    Step::Atomic(v) => &v.header,
                    Step::Batch(v) => &v.header,
                };
                StandardScalars.step_path(vec![header.id.clone()]).unwrap()
            })
            .chain(recipe.obligations.iter().map(|o| o.step.clone()))
            .collect();
        let complete = required_paths.iter().all(|path| {
            state.effects.iter().any(|e| {
                e.step == *path
                    && matches!(
                        e.completion,
                        CompletionKnowledge::Committed | CompletionKnowledge::StateSatisfied
                    )
                    && matches!(
                        e.output,
                        OutputKnowledge::Available { .. } | OutputKnowledge::NotRequired
                    )
            })
        }) && state.effects.iter().all(|e| {
            matches!(
                e.completion,
                CompletionKnowledge::Committed | CompletionKnowledge::StateSatisfied
            )
        }) && (state.conditions.is_empty()
            || condition == ConditionAssessment::Satisfied);
        let disposition = if unknown
            || state
                .effects
                .iter()
                .any(|e| e.recovery == RecoveryState::ReconcileRequired)
        {
            RunDisposition::ReconcileRequired
        } else if state
            .effects
            .iter()
            .any(|e| e.recovery == RecoveryState::ResumeForbidden)
        {
            RunDisposition::ResumeForbidden
        } else if state
            .effects
            .iter()
            .any(|e| matches!(e.output, OutputKnowledge::Unavailable { .. }))
            || condition == ConditionAssessment::Unsatisfied
        {
            RunDisposition::Failed
        } else if state.stop_new_dispatch || state.recovery_owner.is_some() {
            RunDisposition::Waiting
        } else if complete {
            RunDisposition::Completed
        } else {
            RunDisposition::Runnable
        };
        Ok(RunAssessment {
            effect,
            condition,
            disposition,
            diagnostics: vec![],
        })
    }
}

#[cfg(test)]
mod tests;
