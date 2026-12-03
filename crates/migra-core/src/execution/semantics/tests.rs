//! Pure consistency/evidence-routing fixtures. The injected verifier is a spy,
//! not a production schema validator, authority or cryptographic attestation.
use super::*;
use std::cell::Cell;
fn name(v: &str) -> Name {
    StandardScalars.name(v.into()).unwrap()
}
fn id<T>(v: &str) -> Id<T> {
    StandardScalars.identity(v.into()).unwrap()
}
fn revision() -> Revision {
    StandardScalars.revision("original".into()).unwrap()
}
fn digest(domain: &str) -> Digest {
    StandardScalars
        .digest(name(domain), DigestAlgorithm::Sha256, [3; 32])
        .unwrap()
}
fn artifact(kind: &str) -> ArtifactRef {
    ArtifactRef {
        kind: name(kind),
        format_revision: StandardScalars.positive_int(1).unwrap(),
        digest: digest("fixture"),
        byte_length: 12,
    }
}
fn schema() -> SchemaRef {
    SchemaRef {
        id: name("fixture.payload"),
        revision: StandardScalars.positive_int(1).unwrap(),
        digest: digest("fixture-schema"),
    }
}
fn profile() -> RuntimeProfileRef {
    RuntimeProfileRef {
        adapter_id: id("adapter"),
        descriptor: artifact("migra.adapter"),
        profile_id: id("exact-profile"),
        runtime_manifest: artifact("migra.release"),
    }
}
fn target() -> TargetBinding {
    TargetBinding {
        binding: artifact("migra.binding_record"),
        binding_revision: revision(),
        resource_name: name("db"),
        identity: BindingIdentity::Storage {
            authority: artifact("migra.data"),
            namespace: name("arbitrary-namespace"),
            revision: revision(),
        },
        profile: profile(),
    }
}
fn key() -> OperationKey {
    OperationKey {
        namespace: name("fixture.schema"),
        name: name("create"),
        semantic_revision: StandardScalars.positive_int(1).unwrap(),
    }
}
fn descriptor() -> AdapterDescriptor {
    AdapterDescriptor {
        adapter_id: id("adapter"),
        provider_id: id("provider"),
        package: artifact("migra.install_bundle"),
        roles: vec![Role::Execute],
        operations: vec![OperationDescriptor {
            key: key(),
            payload_schema: schema(),
            output_schema: None,
            roles: vec![Role::Execute],
            supports_atomic_group: true,
            supports_batch_chunk: true,
            supports_state_satisfaction: false,
            recovery_schema: None,
        }],
        profiles: vec![ProfileDescriptor {
            profile_id: profile().profile_id,
            runtime_manifest: profile().runtime_manifest,
            operations: vec![key()],
            capabilities: vec![],
            requirements: artifact("migra.data"),
        }],
    }
}
fn operation() -> Operation {
    Operation {
        r#type: name("fixture.schema.create"),
        version: StandardScalars.positive_int(1).unwrap(),
        schema: schema(),
        resource: name("db"),
        payload: SchemaBoundPayload {
            schema: schema(),
            template: artifact("migra.data"),
            bindings: BTreeMap::new(),
        },
        effects: vec![],
        transaction: TransactionRequirement::Required,
        completion: CompletionRequirement::EffectReceipt,
        recovery: RecoveryContract::None,
        output: None,
        required_capabilities: BTreeSet::new(),
    }
}
fn context() -> ReportContext {
    ReportContext {
        target: target(),
        request_id: id("original-request"),
        meaning_digest: digest("request"),
        plan: artifact("migra.plan"),
        attempt: AttemptRef {
            run_id: id("run"),
            activation_id: id("activation"),
            effect_id: id("effect"),
            attempt_id: id("attempt"),
            session_generation: id("session"),
        },
        unit_digest: digest("unit"),
    }
}
struct Verifier {
    authentic: Cell<bool>,
    foreign_digest: Cell<bool>,
    operation_calls: Cell<usize>,
    program_calls: Cell<usize>,
    manifest_calls: Cell<usize>,
    secret_calls: Cell<usize>,
    lookups: Cell<usize>,
    report_calls: Cell<usize>,
}
impl Verifier {
    fn accepted(&self) -> Result<(), Diagnostics> {
        if self.authentic.get() {
            Ok(())
        } else {
            Err(invalid(
                "The trusted fixture owner rejected this exact evidence.",
            ))
        }
    }
}
impl ReportEvidenceVerifier for Verifier {
    fn dispatch(&self, original: &ReportContext, _: &DispatchReport) -> Result<(), Diagnostics> {
        assert_eq!(original.request_id, context().request_id);
        self.report_calls.set(self.report_calls.get() + 1);
        self.accepted()
    }
    fn observation(
        &self,
        original: &ReportContext,
        _: &EffectObservation,
    ) -> Result<(), Diagnostics> {
        assert_eq!(original.request_id, context().request_id);
        self.report_calls.set(self.report_calls.get() + 1);
        self.accepted()
    }
}
impl ExecutionEvidenceVerifier for Verifier {
    fn program(&self, _: &TrustedProgram) -> Result<(), Diagnostics> {
        self.program_calls.set(self.program_calls.get() + 1);
        self.accepted()
    }
    fn operation(
        &self,
        _: &Operation,
        _: &AdapterDescriptor,
        _: &RuntimeProfileRef,
        _: &ArtifactRef,
    ) -> Result<Digest, Diagnostics> {
        self.operation_calls.set(self.operation_calls.get() + 1);
        self.accepted()?;
        Ok(digest(if self.foreign_digest.get() {
            "foreign-domain"
        } else {
            OPERATION_DIGEST_DOMAIN
        }))
    }
    fn manifest(&self, _: &ExecutionManifest) -> Result<(), Diagnostics> {
        self.manifest_calls.set(self.manifest_calls.get() + 1);
        self.accepted()
    }
    fn original_attempt(&self, attempt: &AttemptRef) -> Result<ReportContext, Diagnostics> {
        self.lookups.set(self.lookups.get() + 1);
        if attempt == &context().attempt {
            Ok(context())
        } else {
            Err(invalid(
                "The original attempt is not admitted in this owner.",
            ))
        }
    }
    fn secret_metadata(&self, _: &SecretMetadata) -> Result<(), Diagnostics> {
        self.secret_calls.set(self.secret_calls.get() + 1);
        self.accepted()
    }
}
fn semantics() -> StandardExecutionSemantics<Verifier> {
    StandardExecutionSemantics::new(
        Verifier {
            authentic: Cell::new(true),
            foreign_digest: Cell::new(false),
            operation_calls: Cell::new(0),
            program_calls: Cell::new(0),
            manifest_calls: Cell::new(0),
            secret_calls: Cell::new(0),
            lookups: Cell::new(0),
            report_calls: Cell::new(0),
        },
        ExecutionLimits {
            max_program_entries: 32,
            max_program_bytes: 4096,
            max_descriptor_entries: 128,
            max_payload_nodes: 1024,
            max_payload_depth: 8,
            max_payload_bytes: 4096,
            max_manifest_entries: 128,
            reports: ReportLimits {
                max_coverage_entries: 32,
                max_evidence: 32,
                max_diagnostics: 16,
            },
        },
    )
}
fn validated(
    semantics: &StandardExecutionSemantics<Verifier>,
    value: Operation,
) -> ValidatedOperation {
    semantics
        .validate_operation(
            value,
            &descriptor(),
            &profile(),
            artifact("migra.validation_report"),
        )
        .unwrap_or_else(|_| panic!("fixture operation"))
}
fn manifest(semantics: &StandardExecutionSemantics<Verifier>) -> ExecutionManifest {
    let recipe = RecipeIr {
        kind: RecipeKind::MigraIr,
        ir_version: StandardScalars.positive_int(1).unwrap(),
        context: CandidateContext::Graph {
            project_id: id("project"),
            graph_id: id("graph"),
        },
        change_id: id("change"),
        resources: vec![ResourceDecl {
            name: name("db"),
            kind: name("database"),
            adapter: Some(id("adapter")),
        }],
        inputs: vec![],
        secrets: vec![],
        steps: vec![Step::Invoke(Box::new(InvokeStep {
            header: StepHeader {
                id: name("apply"),
                needs: BTreeSet::new(),
            },
            operation: operation(),
        }))],
        obligations: vec![],
        reverse: vec![],
    };
    ExecutionManifest {
        kind: ExecutionManifestKind::Execution,
        execution_version: StandardScalars.positive_int(1).unwrap(),
        candidate: artifact("migra.candidate"),
        recipe,
        admission_target: target(),
        resources: vec![target()],
        units: vec![PlannedUnit {
            step: StandardScalars.step_path(vec![name("apply")]).unwrap(),
            needs: vec![],
            target: target(),
            template: UnitTemplate::Fixed {
                unit: ExecutionUnit::Single {
                    operation: Box::new(validated(semantics, operation())),
                },
                effect_id: id("effect"),
            },
            template_digest: digest("unit-template"),
        }],
        preconditions: vec![],
        runtime_closure: artifact("migra.install_bundle"),
    }
}
#[test]
fn operation_gate_binds_the_complete_exact_profile_and_requires_the_evidence_owner() {
    let semantics = semantics();
    let original = operation();
    let validated = validated(&semantics, original.clone());
    let view = semantics.operation_view(&validated);
    assert_eq!(view.operation, &original);
    assert_eq!(view.profile, &profile());
    assert_eq!(view.descriptor, &profile().descriptor);
    assert_eq!(
        view.validation_evidence,
        &artifact("migra.validation_report")
    );
    assert_eq!(semantics.verifier.operation_calls.get(), 1);
    for mutation in ["runtime", "payload", "version", "state", "adapter"] {
        let mut raw = operation();
        let mut profile = profile();
        let mut descriptor = descriptor();
        match mutation {
            "runtime" => profile.runtime_manifest = artifact("migra.other_runtime"),
            "payload" => raw.payload.schema.id = name("foreign.schema"),
            "version" => raw.version = StandardScalars.positive_int(2).unwrap(),
            "state" => raw.completion = CompletionRequirement::StateSatisfaction,
            _ => descriptor.adapter_id = id("foreign-adapter"),
        }
        assert!(
            semantics
                .validate_operation(
                    raw,
                    &descriptor,
                    &profile,
                    artifact("migra.validation_report")
                )
                .is_err(),
            "{mutation}"
        );
    }
    assert_eq!(semantics.verifier.operation_calls.get(), 1);
    semantics.verifier.authentic.set(false);
    assert!(
        semantics
            .validate_operation(
                operation(),
                &descriptor(),
                &profile(),
                artifact("migra.validation_report")
            )
            .is_err()
    );
    assert_eq!(semantics.verifier.operation_calls.get(), 2);
    semantics.verifier.authentic.set(true);
    semantics.verifier.foreign_digest.set(true);
    let rejected = semantics
        .validate_operation(
            operation(),
            &descriptor(),
            &profile(),
            artifact("migra.validation_report"),
        )
        .err()
        .unwrap();
    assert_eq!(
        rejected[0].code.as_str(),
        "migra.storage.integrity_mismatch"
    );
}
#[test]
fn operation_ambiguity_and_unrecorded_capabilities_cannot_mint_validation() {
    let semantics = semantics();
    let mut descriptor = descriptor();
    descriptor.operations.push(OperationDescriptor {
        key: OperationKey {
            namespace: name("fixture"),
            name: name("schema.create"),
            semantic_revision: StandardScalars.positive_int(1).unwrap(),
        },
        payload_schema: schema(),
        output_schema: None,
        roles: vec![Role::Execute],
        supports_atomic_group: false,
        supports_batch_chunk: false,
        supports_state_satisfaction: false,
        recovery_schema: None,
    });
    assert!(
        semantics
            .validate_operation(
                operation(),
                &descriptor,
                &profile(),
                artifact("migra.validation_report")
            )
            .is_err()
    );
    let mut descriptor = super::tests::descriptor();
    let mut raw = operation();
    raw.required_capabilities.insert(name("online"));
    descriptor.profiles[0]
        .capabilities
        .push(CapabilityDeclaration {
            name: name("online"),
            declared: true,
            constraints: None,
            conformance: ConformanceDeclaration::NotRun,
        });
    assert!(
        semantics
            .validate_operation(
                raw.clone(),
                &descriptor,
                &profile(),
                artifact("migra.validation_report")
            )
            .is_err()
    );
    assert_eq!(semantics.verifier.operation_calls.get(), 0);
    descriptor.profiles[0].capabilities[0].conformance = ConformanceDeclaration::Recorded {
        report: artifact("migra.data"),
        scope: artifact("migra.data"),
    };
    semantics.verifier.authentic.set(false);
    assert!(
        semantics
            .validate_operation(
                raw.clone(),
                &descriptor,
                &profile(),
                artifact("migra.validation_report")
            )
            .is_err()
    );
    semantics.verifier.authentic.set(true);
    assert!(
        semantics
            .validate_operation(
                raw,
                &descriptor,
                &profile(),
                artifact("migra.validation_report")
            )
            .is_ok()
    );
}
#[test]
fn bounded_nested_payloads_reject_before_proof_verification() {
    let mut semantics = semantics();
    semantics.limits.max_payload_depth = 2;
    let mut raw = operation();
    let mut value = PublicValue::String("leaf".into());
    for _ in 0..4 {
        value = PublicValue::List(vec![value]);
    }
    raw.payload.bindings.insert(
        StandardScalars.pointer("".into()).unwrap(),
        ValueExpr::Literal { value },
    );
    let error = semantics
        .validate_operation(
            raw,
            &descriptor(),
            &profile(),
            artifact("migra.validation_report"),
        )
        .err()
        .unwrap();
    assert_eq!(error[0].code.as_str(), "migra.input.budget_exceeded");
    assert_eq!(semantics.verifier.operation_calls.get(), 0);
}
#[test]
fn manifest_bounds_defaults_atomic_exports_and_reverse_payloads_before_recipe_cloning() {
    for location in ["input", "atomic-output", "reverse"] {
        let mut semantics = semantics();
        semantics.limits.max_payload_depth = 2;
        let mut manifest = manifest(&semantics);
        let expression = ValueExpr::Literal {
            value: PublicValue::List(vec![PublicValue::List(vec![PublicValue::String(
                "deep".into(),
            )])]),
        };
        match location {
            "input" => manifest.recipe.inputs.push(InputDecl {
                name: name("value"),
                r#type: TypeRef {
                    schema: schema(),
                    pointer: StandardScalars.pointer("".into()).unwrap(),
                },
                phase: InputPhase::Build,
                required: false,
                default: Some(expression),
            }),
            "atomic-output" => {
                let Step::Invoke(invoke) = manifest.recipe.steps.remove(0) else {
                    unreachable!()
                };
                manifest
                    .recipe
                    .steps
                    .push(Step::Atomic(Box::new(AtomicStep {
                        header: StepHeader {
                            id: name("apply"),
                            needs: BTreeSet::new(),
                        },
                        resource: name("db"),
                        bindings: BTreeMap::new(),
                        steps: vec![AtomicChild::Invoke(invoke)],
                        outputs: BTreeMap::from([(
                            name("output"),
                            AtomicOutput {
                                source: expression,
                                contract: OutputContract {
                                    r#type: TypeRef {
                                        schema: schema(),
                                        pointer: StandardScalars.pointer("".into()).unwrap(),
                                    },
                                    sensitivity: Sensitivity::Public,
                                    required_for_completion: false,
                                },
                            },
                        )]),
                    })));
            }
            _ => manifest.recipe.reverse.push(ReverseRecipe {
                kind: ReverseKind::Compensation,
                recipe: artifact("migra.ir"),
                prerequisites: vec![SchemaBoundPayload {
                    schema: schema(),
                    template: artifact("migra.data"),
                    bindings: BTreeMap::from([(
                        StandardScalars.pointer("".into()).unwrap(),
                        expression,
                    )]),
                }],
                retained_assets: vec![],
            }),
        }
        let error = semantics.validate_manifest(&manifest).unwrap_err();
        assert_eq!(
            error[0].code.as_str(),
            "migra.input.budget_exceeded",
            "{location}"
        );
        assert_eq!(semantics.verifier.manifest_calls.get(), 0);
    }
}
#[test]
fn programs_keep_argv_literal_and_require_an_explicit_environment_and_policy_owner() {
    let semantics = semantics();
    let original = TrustedProgram {
        executable: artifact("migra.install_bundle"),
        runtime: artifact("migra.release"),
        arguments: vec!["".into(), "$(literal); no shell".into()],
        cwd_snapshot: artifact("migra.source_snapshot"),
        environment_names: vec!["EXPLICIT".into()],
        public_environment: BTreeMap::from([("EXPLICIT".into(), "literal=value".into())]),
        policy: artifact("migra.data"),
    };
    semantics.validate_program(&original).unwrap();
    for mutation in ["nul", "extra", "duplicate", "name"] {
        let mut program = original.clone();
        match mutation {
            "nul" => program.arguments.push("bad\0arg".into()),
            "extra" => {
                program
                    .public_environment
                    .insert("UNDECLARED".into(), "value".into());
            }
            "duplicate" => program.environment_names.push("EXPLICIT".into()),
            _ => program.environment_names.push("A=B".into()),
        }
        assert!(semantics.validate_program(&program).is_err());
    }
    assert_eq!(semantics.verifier.program_calls.get(), 1);
    semantics.verifier.authentic.set(false);
    assert!(semantics.validate_program(&original).is_err());
}
#[test]
fn manifests_bind_units_to_resources_check_dependencies_and_always_verify_original_evidence() {
    let semantics = semantics();
    let original = manifest(&semantics);
    semantics.validate_manifest(&original).unwrap();
    assert_eq!(semantics.verifier.manifest_calls.get(), 1);
    let mut changed = manifest(&semantics);
    changed.units[0].target.binding_revision = StandardScalars.revision("foreign".into()).unwrap();
    assert!(semantics.validate_manifest(&changed).is_err());
    let mut cyclic = manifest(&semantics);
    let Step::Invoke(step) = &cyclic.recipe.steps[0] else {
        unreachable!()
    };
    let mut second = step.clone();
    second.header.id = name("second");
    cyclic.recipe.steps.push(Step::Invoke(second));
    let first_path = cyclic.units[0].step.clone();
    let second_path = StandardScalars.step_path(vec![name("second")]).unwrap();
    cyclic.units[0].needs.push(second_path.clone());
    cyclic.units.push(PlannedUnit {
        step: second_path,
        needs: vec![first_path],
        target: target(),
        template: UnitTemplate::Fixed {
            unit: ExecutionUnit::Single {
                operation: Box::new(validated(&semantics, operation())),
            },
            effect_id: id("second-effect"),
        },
        template_digest: digest("second-template"),
    });
    assert!(semantics.validate_manifest(&cyclic).is_err());
    let mut atomic = manifest(&semantics);
    let mut raw = operation();
    raw.transaction = TransactionRequirement::Forbidden;
    atomic.units[0].template = UnitTemplate::Fixed {
        unit: ExecutionUnit::AtomicGroup {
            members: vec![AtomicMember::Invoke {
                operation: Box::new(validated(&semantics, raw)),
            }],
            resource_name: name("db"),
        },
        effect_id: id("effect"),
    };
    assert!(semantics.validate_manifest(&atomic).is_err());
    assert_eq!(semantics.verifier.manifest_calls.get(), 1);
    semantics.verifier.authentic.set(false);
    assert!(semantics.validate_manifest(&original).is_err());
}
fn dispatch() -> DispatchReport {
    let original = context();
    DispatchReport {
        attempt: original.attempt.clone(),
        unit_digest: original.unit_digest,
        stage: DispatchStage::Unknown,
        effect: EffectOutcome::Unknown { evidence: vec![] },
        changes: ChangeKnowledge::Unknown,
        output: OutputState::Unknown { evidence: vec![] },
        guard: GuardState::Unknown { evidence: vec![] },
        continuation: Continuation::NoFurtherDispatch,
        authority_revision: None,
        effect_revision: None,
        stamp: ObservationStamp {
            observed_at: StandardScalars
                .timestamp("2026-11-04T00:00:00Z".into())
                .unwrap(),
            evidence: vec![],
        },
        diagnostics: vec![],
        recovery: RecoveryKey {
            target: original.target,
            request_id: original.request_id,
            meaning_digest: original.meaning_digest,
            plan: original.plan,
            attempt: Some(original.attempt),
            reservation: None,
        },
    }
}
#[test]
fn report_validation_looks_up_original_context_and_never_adopts_report_claims_as_expected_facts() {
    let semantics = semantics();
    let report = dispatch();
    semantics.validate_dispatch_report(&report).unwrap();
    let mut forged = dispatch();
    forged.recovery.request_id = id("foreign-request");
    assert!(semantics.validate_dispatch_report(&forged).is_err());
    assert_eq!(semantics.verifier.report_calls.get(), 1);
    let mut foreign = dispatch();
    foreign.attempt.attempt_id = id("foreign-attempt");
    assert!(semantics.validate_dispatch_report(&foreign).is_err());
    let observation = EffectObservation {
        attempt: context().attempt,
        effect: EffectOutcome::Unknown { evidence: vec![] },
        changes: ChangeKnowledge::Unknown,
        output: OutputState::Unknown { evidence: vec![] },
        guard: GuardState::Unknown { evidence: vec![] },
        authority_revision: None,
        effect_revision: None,
        coverage: Coverage {
            requested: vec![],
            checked: vec![],
            excluded: vec![],
            unsupported: vec![],
        },
        stamp: report.stamp,
        diagnostics: vec![],
    };
    semantics.validate_observation(&observation).unwrap();
    assert_eq!(semantics.verifier.report_calls.get(), 2);
    semantics.verifier.authentic.set(false);
    assert!(semantics.validate_observation(&observation).is_err());
}
#[test]
fn secret_metadata_requires_scoped_evidence_and_the_original_authenticated_provider() {
    let semantics = semantics();
    let mut metadata = SecretMetadata {
        provider: artifact("migra.install_bundle"),
        purpose: ExecutionSecretPurpose::Semantic {
            slot: name("protected-slot"),
            provider_version: "exact-version".into(),
            protected_snapshot: None,
        },
        expires_at: None,
        recoverable: false,
        delegable: false,
        evidence: vec![artifact("migra.data")],
    };
    semantics.validate_secret_metadata(&metadata).unwrap();
    metadata.evidence.push(metadata.evidence[0].clone());
    assert!(semantics.validate_secret_metadata(&metadata).is_err());
    metadata.evidence.pop();
    metadata.purpose = ExecutionSecretPurpose::Authentication {
        issuer: id("issuer"),
        principal: id("principal"),
        audience: "target-service".into(),
        target: Box::new(CredentialTarget::Resolved { target: target() }),
        allowed_actions: vec![name("inspect")],
        renewable: false,
    };
    semantics.validate_secret_metadata(&metadata).unwrap();
    assert_eq!(semantics.verifier.secret_calls.get(), 2);
    semantics.verifier.authentic.set(false);
    assert!(semantics.validate_secret_metadata(&metadata).is_err());
}
