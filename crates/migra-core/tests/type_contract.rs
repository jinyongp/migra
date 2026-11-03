use migra_core::*;
use std::any::TypeId;
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn identities_are_distinct_even_when_the_external_text_is_equal() {
    // Distinct namespaces must remain different Rust types. No constructor is
    // invented merely to manufacture evidence for this compile-time guarantee.
    let identities = [
        TypeId::of::<RequestId>(),
        TypeId::of::<InvocationId>(),
        TypeId::of::<RunId>(),
        TypeId::of::<ActivationId>(),
        TypeId::of::<EffectId>(),
        TypeId::of::<AttemptId>(),
        TypeId::of::<SessionGeneration>(),
        TypeId::of::<PhysicalTargetId>(),
        TypeId::of::<RegisteredTargetId>(),
        TypeId::of::<IncarnationId>(),
        TypeId::of::<ProjectId>(),
        TypeId::of::<ScopeId>(),
        TypeId::of::<GraphId>(),
        TypeId::of::<EnvironmentId>(),
        TypeId::of::<BindingId>(),
        TypeId::of::<WorktreeId>(),
        TypeId::of::<OperationId>(),
        TypeId::of::<ActorId>(),
        TypeId::of::<ChangeId>(),
        TypeId::of::<WriterId>(),
        TypeId::of::<CompileAttemptId>(),
        TypeId::of::<ObligationId>(),
        TypeId::of::<DraftId>(),
        TypeId::of::<SourceRootId>(),
    ];
    assert_eq!(
        identities.len(),
        identities.into_iter().collect::<BTreeSet<_>>().len()
    );
}

#[test]
fn complete_runtime_profile_is_usable_as_an_exact_provider_map_key() {
    // The caller supplies a valid fixed profile and arbitrary service reference.
    // Type checking this consumer must permit insertion and exact lookup without
    // inventing a profile constructor or calling a provider implementation.
    fn insert_and_find<V: ?Sized>(profile: RuntimeProfileRef, value: &V) -> Option<&V> {
        let mut services = BTreeMap::new();
        services.insert(profile.clone(), value);
        services.remove(&profile)
    }
    let consumer: fn(RuntimeProfileRef, &str) -> Option<&str> = insert_and_find::<str>;
    let _ = consumer;
}

#[test]
fn validation_boundaries_are_explicit_in_the_semantic_surface() {
    fn contract<T: DomainSemantics + ?Sized>() {
        type SourceResult = Result<Validated<SourceSnapshot>, DomainViolation>;
        let _: fn(&T, SourceSnapshot, ResourceBudget) -> SourceResult = T::validate_source;
        type LockResult = Result<Validated<LockSnapshot>, DomainViolation>;
        let _: fn(&T, LockSnapshot, Vec<ValidationProof>) -> LockResult =
            T::validate_lock_projection;
        type RecipeResult = Result<Validated<RecipeIr>, DomainViolation>;
        let _: fn(&T, RecipeIr, &Validated<LockSnapshot>, Vec<ValidationProof>) -> RecipeResult =
            T::validate_recipe;
        type CandidateResult = Result<Validated<CandidateBundle>, DomainViolation>;
        let _: fn(&T, CandidateBundle, CandidateValidationInput) -> CandidateResult =
            T::validate_candidate;
        type PlanResult = Result<Validated<BoundPlanCore>, DomainViolation>;
        let _: fn(&T, BoundPlanCore, &Validated<CandidateBundle>) -> PlanResult =
            T::validate_plan_core;
    }
    contract::<dyn DomainSemantics>();
}

#[test]
fn candidate_validation_output_can_be_used_directly_to_validate_a_plan() {
    fn consumer(
        semantics: &dyn DomainSemantics,
        snapshot: CompilationSnapshot,
        source_budget: ResourceBudget,
        candidate: CandidateBundle,
        plan: BoundPlanCore,
    ) -> Result<Validated<BoundPlanCore>, DomainViolation> {
        let _source = semantics.validate_source(snapshot.source.clone(), source_budget)?;
        let candidate = semantics.validate_candidate(
            candidate,
            CandidateValidationInput::SourceCompilation {
                snapshot: Box::new(snapshot),
            },
        )?;
        // A separately validated manifest cannot be minted by a caller. The
        // candidate verifier's actual owned proof must satisfy this next port.
        semantics.validate_plan_core(plan, &candidate)
    }
    type ValidatingConsumer = fn(
        &dyn DomainSemantics,
        CompilationSnapshot,
        ResourceBudget,
        CandidateBundle,
        BoundPlanCore,
    ) -> Result<Validated<BoundPlanCore>, DomainViolation>;
    let _: ValidatingConsumer = consumer;
}

#[test]
fn reducers_require_validated_state_and_do_not_issue_authority_revisions() {
    fn contract<T: RunSemantics + ?Sized>() {
        type Reduction = Result<Validated<StateDelta>, DomainViolation>;
        let _: fn(&T, &Validated<RunState>, TransitionEvent) -> Reduction = T::reduce_run;
        type Assessment = Result<RunAssessment, DomainViolation>;
        let _: fn(&T, &Validated<RecipeIr>, &Validated<RunState>) -> Assessment = T::assess_run;
    }
    contract::<dyn RunSemantics>();
}

#[test]
fn squash_validation_is_separate_from_route_selection_and_catalog_cas() {
    fn contract<T: SquashSemantics + ?Sized>() {
        type ManifestResult = Result<Validated<SquashManifest>, DomainViolation>;
        let _: fn(&T, SquashManifest, Vec<ArtifactRef>, Vec<ValidationProof>) -> ManifestResult =
            T::validate_squash;
        type EntryResult = Result<Vec<SquashEntry>, DomainViolation>;
        let _: fn(&T, &Validated<SquashManifest>, Vec<Evidence>) -> EntryResult =
            T::select_squash_entry;
        type CatalogResult = Result<Validated<SquashCatalogRecord>, DomainViolation>;
        let _: fn(&T, SquashCatalogTransition) -> CatalogResult = T::validate_squash_transition;
    }
    contract::<dyn SquashSemantics>();
}

#[test]
fn only_four_step_kinds_and_restricted_container_members_compile() {
    let top_level: fn(Step) -> &'static str = |step| match step {
        Step::Invoke(_) => "invoke",
        Step::Assert(_) => "assert",
        Step::Atomic(_) => "atomic",
        Step::Batch(_) => "batch",
    };
    let atomic: fn(AtomicChild) -> &'static str = |step| match step {
        AtomicChild::Invoke(_) => "invoke",
        AtomicChild::Assert(_) => "assert",
    };
    let batch: fn(BatchChild) -> &'static str = |step| match step {
        BatchChild::Invoke(_) => "invoke",
        BatchChild::Assert(_) => "assert",
        BatchChild::Atomic(_) => "atomic",
    };
    let _ = (top_level, atomic, batch);
}

#[test]
fn effect_completion_and_output_availability_have_separate_axes() {
    let completion: fn(CompletionKnowledge) -> &'static str = |state| match state {
        CompletionKnowledge::Pending => "pending",
        CompletionKnowledge::Running => "running",
        CompletionKnowledge::Committed => "committed",
        CompletionKnowledge::RolledBack => "rolled_back",
        CompletionKnowledge::FailedConfirmed => "failed_confirmed",
        CompletionKnowledge::StateSatisfied => "state_satisfied",
        CompletionKnowledge::Unknown => "unknown",
    };
    let output: fn(OutputKnowledge) -> &'static str = |state| match state {
        OutputKnowledge::NotRequired => "not_required",
        OutputKnowledge::Available { .. } => "available",
        OutputKnowledge::Unavailable { .. } => "unavailable",
        OutputKnowledge::Unknown => "unknown",
    };
    assert_eq!(completion(CompletionKnowledge::Committed), "committed");
    assert_eq!(
        output(OutputKnowledge::Unavailable {
            diagnostics: Vec::new()
        }),
        "unavailable"
    );
}

#[test]
fn semantic_law_registry_has_unique_entries_and_covers_each_boundary() {
    let laws: BTreeSet<_> = VALIDATION_LAWS.iter().map(|law| law.law).collect();
    assert_eq!(laws.len(), VALIDATION_LAWS.len());
    let boundaries: BTreeSet<_> = VALIDATION_LAWS.iter().map(|law| law.boundary).collect();
    assert_eq!(
        boundaries,
        BTreeSet::from([
            ValidationBoundary::Source,
            ValidationBoundary::Lock,
            ValidationBoundary::Recipe,
            ValidationBoundary::Candidate,
            ValidationBoundary::Plan,
            ValidationBoundary::Value,
            ValidationBoundary::Run,
            ValidationBoundary::Squash,
        ])
    );
}

#[test]
fn independent_safety_expectations_keep_uncertainty_and_identity_failures_distinct() {
    // Independent consumer expectations, not observations from an implemented
    // validator. A future provider must also pass actual conformance fixtures.
    let expectations = [
        (
            SemanticLaw::CancelAcknowledgementDoesNotProveRollback,
            DomainViolationCode::UnresolvedEffect,
        ),
        (
            SemanticLaw::CompleteEffectCanHaveUnavailableOutput,
            DomainViolationCode::OutputUnavailable,
        ),
        (
            SemanticLaw::HistoryIdentityExcludesEnvironmentAliasWorktreeAndRevision,
            DomainViolationCode::IdentityMismatch,
        ),
        (
            SemanticLaw::ResourceIntentNeverFabricatesDatabaseIdentity,
            DomainViolationCode::IdentityMismatch,
        ),
        (
            SemanticLaw::CommittedProducerIsNeverRerunForOutput,
            DomainViolationCode::InvalidTransition,
        ),
        (
            SemanticLaw::ReplacementLineageIsAcyclic,
            DomainViolationCode::DependencyCycle,
        ),
        (
            SemanticLaw::PreserveOriginalRetainsRecoveryClosure,
            DomainViolationCode::MissingFixedBytes,
        ),
        (
            SemanticLaw::SquashCatalogTransitionUsesExpectedRevision,
            DomainViolationCode::StaleRevision,
        ),
    ];
    for (id, expected) in expectations {
        let declaration = VALIDATION_LAWS
            .iter()
            .find(|law| law.law == id)
            .expect("required safety law");
        assert_eq!(declaration.violation, expected, "{id:?}");
    }
}
