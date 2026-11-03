use super::*;

fn name(raw: &str) -> Name {
    StandardScalars.name(raw.into()).unwrap()
}
fn id<T>(raw: &str) -> Id<T> {
    StandardScalars.identity(raw.into()).unwrap()
}
fn revision(raw: &str) -> Revision {
    StandardScalars.revision(raw.into()).unwrap()
}
fn artifact() -> ArtifactRef {
    ArtifactRef {
        kind: name("test"),
        format_revision: StandardScalars.positive_int(1).unwrap(),
        digest: StandardScalars
            .digest(name("test"), DigestAlgorithm::Sha256, [1; 32])
            .unwrap(),
        byte_length: 1,
    }
}
fn profile() -> RuntimeProfileRef {
    RuntimeProfileRef {
        adapter_id: id("postgres"),
        descriptor: artifact(),
        profile_id: id("native"),
        runtime_manifest: artifact(),
    }
}
fn evidence() -> Evidence {
    let a = artifact();
    Evidence {
        artifact: a.clone(),
        observed_at: StandardScalars
            .timestamp("2026-11-03T00:00:00Z".into())
            .unwrap(),
        coverage: ObjectCoverage {
            selection: ObjectSelector {
                r#type: name("db"),
                version: a.format_revision.clone(),
                schema: SchemaRef {
                    id: name("schema"),
                    revision: a.format_revision.clone(),
                    digest: a.digest.clone(),
                },
                value: a,
            },
            mode: CoverageMode::DeclaredSubset,
            required_facets: BTreeSet::new(),
        },
        profile: profile(),
    }
}
fn pending() -> (EffectState, AttemptState) {
    (
        EffectState {
            effect_id: id("effect-original"),
            step: StandardScalars.step_path(vec![name("change")]).unwrap(),
            iteration_key: None,
            dispatch: DispatchKnowledge::NotStarted,
            completion: CompletionKnowledge::Pending,
            changes: ChangeKnowledge::None,
            output: OutputKnowledge::NotRequired,
            attempts: vec![],
            evidence: vec![],
            recovery: RecoveryState::Open,
        },
        AttemptState {
            attempt_id: id("attempt-original"),
            generation: id("generation-original"),
            profile: profile(),
            status: AttemptStatus::Prepared,
            cancel: CancelKnowledge::None,
            dispatch_fenced: false,
        },
    )
}
fn prepared() -> Validated<RunState> {
    let state = StandardRunSemantics.admitted(id("run-original"), artifact(), revision("r0"));
    let (effect, attempt) = pending();
    let delta = StandardRunSemantics
        .reduce_run(
            &state,
            TransitionEvent::Prepare {
                expected_revision: revision("r0"),
                effect: Box::new(effect),
                attempt: Box::new(attempt),
            },
        )
        .unwrap();
    StandardRunSemantics.advance(delta, revision("r1")).unwrap()
}
fn dispatched() -> Validated<RunState> {
    let delta = StandardRunSemantics
        .reduce_run(
            &prepared(),
            TransitionEvent::DispatchIntent {
                expected_revision: revision("r1"),
                effect_id: id("effect-original"),
                attempt_id: id("attempt-original"),
            },
        )
        .unwrap();
    StandardRunSemantics.advance(delta, revision("r2")).unwrap()
}
fn fact(completion: CompletionKnowledge, changes: ChangeKnowledge) -> EffectFact {
    EffectFact {
        effect_id: id("effect-original"),
        attempt_id: id("attempt-original"),
        generation: id("generation-original"),
        dispatch: DispatchKnowledge::Sent,
        completion,
        changes,
        output: OutputKnowledge::NotRequired,
        evidence: vec![evidence()],
    }
}

#[test]
fn dispatch_intent_preserves_uncertainty_before_io() {
    let state = dispatched();
    let effect = &state.get().effects[0];
    assert_eq!(effect.dispatch, DispatchKnowledge::Unknown);
    assert_eq!(effect.completion, CompletionKnowledge::Unknown);
    assert_eq!(effect.changes, ChangeKnowledge::Unknown);
    assert_eq!(effect.recovery, RecoveryState::ReconcileRequired);
}

#[test]
fn stale_revision_and_generation_are_rejected() {
    let state = dispatched();
    let mut original = fact(CompletionKnowledge::Committed, ChangeKnowledge::Complete);
    original.generation = id("different-generation");
    assert!(
        StandardRunSemantics
            .reduce_run(
                &state,
                TransitionEvent::Observe {
                    expected_revision: revision("r2"),
                    fact: original
                }
            )
            .is_err()
    );
    let error = StandardRunSemantics
        .reduce_run(
            &state,
            TransitionEvent::Observe {
                expected_revision: revision("r1"),
                fact: fact(CompletionKnowledge::Committed, ChangeKnowledge::Complete),
            },
        )
        .unwrap_err();
    assert_eq!(error.code, DomainViolationCode::StaleRevision);
}

#[test]
fn cancel_fences_dispatch_without_claiming_rollback() {
    let delta = StandardRunSemantics
        .reduce_run(
            &dispatched(),
            TransitionEvent::RequestCancel {
                expected_revision: revision("r2"),
                effect_id: id("effect-original"),
                attempt_id: id("attempt-original"),
                generation: id("generation-original"),
                transmitted: true,
                evidence: vec![],
            },
        )
        .unwrap();
    let state = StandardRunSemantics.advance(delta, revision("r3")).unwrap();
    assert!(state.get().stop_new_dispatch);
    let effect = &state.get().effects[0];
    assert!(effect.attempts[0].dispatch_fenced);
    assert_eq!(effect.attempts[0].cancel, CancelKnowledge::Attempted);
    assert_eq!(effect.completion, CompletionKnowledge::Unknown);
    let (mut next_effect, mut next_attempt) = pending();
    next_effect.effect_id = id("second-effect");
    next_attempt.attempt_id = id("second-attempt");
    next_attempt.generation = id("second-generation");
    assert!(
        StandardRunSemantics
            .reduce_run(
                &state,
                TransitionEvent::Prepare {
                    expected_revision: revision("r3"),
                    effect: Box::new(next_effect),
                    attempt: Box::new(next_attempt)
                }
            )
            .is_err()
    );
}

#[test]
fn terminal_facts_survive_weaker_observations_and_conflicts_keep_both_evidence() {
    let delta = StandardRunSemantics
        .reduce_run(
            &dispatched(),
            TransitionEvent::Observe {
                expected_revision: revision("r2"),
                fact: fact(CompletionKnowledge::Committed, ChangeKnowledge::Complete),
            },
        )
        .unwrap();
    let committed = StandardRunSemantics.advance(delta, revision("r3")).unwrap();
    let delta = StandardRunSemantics
        .reduce_run(
            &committed,
            TransitionEvent::Observe {
                expected_revision: revision("r3"),
                fact: fact(CompletionKnowledge::Unknown, ChangeKnowledge::Unknown),
            },
        )
        .unwrap();
    assert_eq!(
        delta.get().next.effects[0].completion,
        CompletionKnowledge::Committed
    );
    let delta = StandardRunSemantics
        .reduce_run(
            &committed,
            TransitionEvent::Observe {
                expected_revision: revision("r3"),
                fact: fact(CompletionKnowledge::RolledBack, ChangeKnowledge::None),
            },
        )
        .unwrap();
    assert_eq!(
        delta.get().next.effects[0].completion,
        CompletionKnowledge::Unknown
    );
    assert_eq!(delta.get().next.effects[0].evidence.len(), 2);
}

#[test]
fn close_and_reconcile_cannot_invent_outcome() {
    let delta = StandardRunSemantics
        .reduce_run(
            &dispatched(),
            TransitionEvent::CloseAttempt {
                expected_revision: revision("r2"),
                effect_id: id("effect-original"),
                attempt_id: id("attempt-original"),
                generation: id("generation-original"),
                resource_state: ResourceState::Released,
                evidence: vec![evidence()],
            },
        )
        .unwrap();
    let closed = StandardRunSemantics.advance(delta, revision("r3")).unwrap();
    assert_eq!(
        closed.get().effects[0].completion,
        CompletionKnowledge::Unknown
    );
    for stopped in [false, true] {
        let result = StandardRunSemantics.reduce_run(
            &closed,
            TransitionEvent::ReconcileBoundary {
                expected_revision: revision("r3"),
                effect_id: id("effect-original"),
                evidence: vec![evidence()],
                original_writer_stopped: stopped,
                original_guard_released: true,
                current_preconditions: Condition::Satisfied {
                    evidence: vec![evidence()],
                },
            },
        );
        if stopped {
            assert_eq!(
                result.unwrap().get().next.effects[0].recovery,
                RecoveryState::ReconcileRequired
            );
        } else {
            assert!(result.is_err());
        }
    }
}

#[test]
fn committed_producer_is_never_retried_for_missing_output() {
    let mut observed = fact(CompletionKnowledge::Committed, ChangeKnowledge::Complete);
    observed.output = OutputKnowledge::Unavailable {
        diagnostics: vec![],
    };
    let delta = StandardRunSemantics
        .reduce_run(
            &dispatched(),
            TransitionEvent::Observe {
                expected_revision: revision("r2"),
                fact: observed,
            },
        )
        .unwrap();
    let state = StandardRunSemantics.advance(delta, revision("r3")).unwrap();
    let (effect, mut attempt) = pending();
    attempt.attempt_id = id("another-attempt");
    attempt.generation = id("another-generation");
    assert!(
        StandardRunSemantics
            .reduce_run(
                &state,
                TransitionEvent::Prepare {
                    expected_revision: revision("r3"),
                    effect: Box::new(effect),
                    attempt: Box::new(attempt)
                }
            )
            .is_err()
    );
    assert!(
        StandardRunSemantics
            .reduce_run(
                &state,
                TransitionEvent::StoreOutput {
                    expected_revision: revision("r3"),
                    effect_id: id("effect-original"),
                    values: vec![],
                    evidence: vec![]
                }
            )
            .is_err()
    );
}

#[test]
fn recovery_ownership_does_not_expire_or_get_stolen() {
    let delta = StandardRunSemantics
        .reduce_run(
            &dispatched(),
            TransitionEvent::RecoveryClaim {
                expected_revision: revision("r2"),
                owner: id("owner-a"),
            },
        )
        .unwrap();
    let state = StandardRunSemantics.advance(delta, revision("r3")).unwrap();
    assert!(
        StandardRunSemantics
            .reduce_run(
                &state,
                TransitionEvent::RecoveryClaim {
                    expected_revision: revision("r3"),
                    owner: id("owner-b")
                }
            )
            .is_err()
    );
    assert!(
        StandardRunSemantics
            .reduce_run(
                &state,
                TransitionEvent::RecoveryRelease {
                    expected_revision: revision("r3"),
                    owner: id("owner-a"),
                    resume_allowed: true,
                    evidence: vec![evidence()]
                }
            )
            .is_err()
    );
}

#[test]
fn distinct_effects_may_share_a_guard_session_generation() {
    let state = prepared();
    let (mut effect, mut attempt) = pending();
    effect.effect_id = id("second-effect");
    effect.step = StandardScalars
        .step_path(vec![name("second-change")])
        .unwrap();
    attempt.attempt_id = id("second-attempt");
    let delta = StandardRunSemantics
        .reduce_run(
            &state,
            TransitionEvent::Prepare {
                expected_revision: revision("r1"),
                effect: Box::new(effect),
                attempt: Box::new(attempt),
            },
        )
        .unwrap();
    assert_eq!(delta.get().next.effects.len(), 2);
    assert_eq!(
        delta.get().next.effects[0].attempts[0].generation,
        delta.get().next.effects[1].attempts[0].generation
    );
}

#[test]
fn weaker_output_observation_cannot_erase_retained_output() {
    let mut original = fact(CompletionKnowledge::Committed, ChangeKnowledge::Complete);
    let proof = evidence();
    original.output = OutputKnowledge::Available {
        values: vec![OutputValue {
            step: StandardScalars.step_path(vec![name("change")]).unwrap(),
            iteration_key: None,
            value: ResolvedValue::Public {
                r#type: TypeRef {
                    schema: proof.coverage.selection.schema.clone(),
                    pointer: StandardScalars.pointer("".into()).unwrap(),
                },
                value: PublicValue::Boolean(true),
            },
            evidence: vec![proof],
            visibility: OutputVisibility::Committed,
        }],
    };
    let delta = StandardRunSemantics
        .reduce_run(
            &dispatched(),
            TransitionEvent::Observe {
                expected_revision: revision("r2"),
                fact: original,
            },
        )
        .unwrap();
    let state = StandardRunSemantics.advance(delta, revision("r3")).unwrap();
    let mut weaker = fact(CompletionKnowledge::Committed, ChangeKnowledge::Complete);
    weaker.output = OutputKnowledge::Unavailable {
        diagnostics: vec![],
    };
    let delta = StandardRunSemantics
        .reduce_run(
            &state,
            TransitionEvent::Observe {
                expected_revision: revision("r3"),
                fact: weaker,
            },
        )
        .unwrap();
    assert!(matches!(
        delta.get().next.effects[0].output,
        OutputKnowledge::Available { .. }
    ));
}

#[test]
fn stopped_writer_with_only_running_observation_is_not_safe_to_retry() {
    let delta = StandardRunSemantics
        .reduce_run(
            &dispatched(),
            TransitionEvent::Observe {
                expected_revision: revision("r2"),
                fact: fact(CompletionKnowledge::Running, ChangeKnowledge::None),
            },
        )
        .unwrap();
    let state = StandardRunSemantics.advance(delta, revision("r3")).unwrap();
    let delta = StandardRunSemantics
        .reduce_run(
            &state,
            TransitionEvent::CloseAttempt {
                expected_revision: revision("r3"),
                effect_id: id("effect-original"),
                attempt_id: id("attempt-original"),
                generation: id("generation-original"),
                resource_state: ResourceState::Released,
                evidence: vec![evidence()],
            },
        )
        .unwrap();
    let state = StandardRunSemantics.advance(delta, revision("r4")).unwrap();
    let delta = StandardRunSemantics
        .reduce_run(
            &state,
            TransitionEvent::ReconcileBoundary {
                expected_revision: revision("r4"),
                effect_id: id("effect-original"),
                evidence: vec![evidence()],
                original_writer_stopped: true,
                original_guard_released: true,
                current_preconditions: Condition::Satisfied {
                    evidence: vec![evidence()],
                },
            },
        )
        .unwrap();
    assert_eq!(
        delta.get().next.effects[0].recovery,
        RecoveryState::ReconcileRequired
    );
}

#[test]
fn cancel_and_close_observations_cannot_downgrade_confirmed_history() {
    let mut state = dispatched();
    for (n, transmitted) in [(2, true), (3, false)] {
        let delta = StandardRunSemantics
            .reduce_run(
                &state,
                TransitionEvent::RequestCancel {
                    expected_revision: revision(&format!("r{n}")),
                    effect_id: id("effect-original"),
                    attempt_id: id("attempt-original"),
                    generation: id("generation-original"),
                    transmitted,
                    evidence: vec![],
                },
            )
            .unwrap();
        state = StandardRunSemantics
            .advance(delta, revision(&format!("r{}", n + 1)))
            .unwrap();
    }
    assert_eq!(
        state.get().effects[0].attempts[0].cancel,
        CancelKnowledge::Attempted
    );
    for (n, resource_state) in [(4, ResourceState::Released), (5, ResourceState::Unknown)] {
        let delta = StandardRunSemantics
            .reduce_run(
                &state,
                TransitionEvent::CloseAttempt {
                    expected_revision: revision(&format!("r{n}")),
                    effect_id: id("effect-original"),
                    attempt_id: id("attempt-original"),
                    generation: id("generation-original"),
                    resource_state,
                    evidence: vec![evidence()],
                },
            )
            .unwrap();
        state = StandardRunSemantics
            .advance(delta, revision(&format!("r{}", n + 1)))
            .unwrap();
    }
    assert_eq!(
        state.get().effects[0].attempts[0].status,
        AttemptStatus::Closed
    );
    assert_eq!(
        state.get().effects[0].completion,
        CompletionKnowledge::Unknown
    );
}

#[test]
fn empty_output_is_not_proof_of_available_producer_value() {
    let mut original = fact(CompletionKnowledge::Committed, ChangeKnowledge::Complete);
    original.output = OutputKnowledge::Available { values: vec![] };
    assert!(
        StandardRunSemantics
            .reduce_run(
                &dispatched(),
                TransitionEvent::Observe {
                    expected_revision: revision("r2"),
                    fact: original
                }
            )
            .is_err()
    );
    let delta = StandardRunSemantics
        .reduce_run(
            &dispatched(),
            TransitionEvent::Observe {
                expected_revision: revision("r2"),
                fact: fact(CompletionKnowledge::Committed, ChangeKnowledge::Complete),
            },
        )
        .unwrap();
    let state = StandardRunSemantics.advance(delta, revision("r3")).unwrap();
    assert!(
        StandardRunSemantics
            .reduce_run(
                &state,
                TransitionEvent::StoreOutput {
                    expected_revision: revision("r3"),
                    effect_id: id("effect-original"),
                    values: vec![],
                    evidence: vec![evidence()]
                }
            )
            .is_err()
    );
}
