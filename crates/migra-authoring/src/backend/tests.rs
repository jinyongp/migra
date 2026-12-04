use super::*;
use c::DomainSemantics;
use serde_json::json;
type Export = fn(&c::Diagnostics) -> Result<w::domain::Diagnostics, SemanticBridgeError>;

#[test]
fn operation_projection_uses_exact_canonical_bytes_and_real_offline_schema_attestation() {
    let (original, _, _, _, _, _) = fixture();
    let envelope_schema = original
        .schemas
        .roots
        .iter()
        .find(|s| s.id.as_str() == "migra.operation")
        .unwrap()
        .clone();
    let payload_document = fixed(
        "migra.schema",
        serde_json::json!({"type":"object","properties":{"sql":{"type":"string"}},"required":["sql"],"additionalProperties":false}),
    );
    let payload_schema = c::SchemaRef {
        id: schema::name("fixture.bound-sql"),
        revision: StandardScalars.positive_int(1).unwrap(),
        digest: payload_document.reference.digest.clone(),
    };
    let template = fixed("migra.data", serde_json::json!({"sql":"SELECT $1"}));
    let mut closure = original.schemas.clone();
    closure.roots.push(payload_schema.clone());
    closure.documents.push(c::ArtifactEntry {
        name: schema::name("bound-sql.schema"),
        artifact: payload_document.reference.clone(),
    });
    let mut objects = original.fixed_bytes();
    objects.push(payload_document);
    objects.push(SchemaValidationBytes {
        reference: template.reference.clone(),
        bytes: template.bytes.clone(),
    });
    let backend = FixedBackend::new(
        original.reader.clone(),
        closure,
        objects,
        budget(),
        export as Export,
    )
    .unwrap();
    let operation = c::Operation {
        r#type: schema::name("fixture.sql.bound"),
        version: StandardScalars.positive_int(1).unwrap(),
        schema: envelope_schema.clone(),
        resource: schema::name("arbitrary-resource"),
        payload: c::SchemaBoundPayload {
            schema: payload_schema,
            template: template.reference.clone(),
            bindings: BTreeMap::new(),
        },
        effects: vec![],
        transaction: c::TransactionRequirement::Required,
        completion: c::CompletionRequirement::EffectReceipt,
        recovery: c::RecoveryContract::None,
        output: None,
        required_capabilities: Default::default(),
    };
    let (reference, proof) = backend.attest_operation(&operation).unwrap();
    assert_eq!(reference.kind.as_str(), "migra.operation");
    assert_eq!(
        reference.digest.domain().as_str(),
        c::OPERATION_DIGEST_DOMAIN
    );
    let claims = proof.claims();
    assert_eq!(claims.subject, &reference);
    assert_eq!(claims.schema, &envelope_schema);
    assert_eq!(claims.validator, backend.validator());
    assert!(
        backend
            .fixed_bytes()
            .iter()
            .any(|v| &v.reference == claims.report)
    );
    let bytes = backend.read(&reference).unwrap();
    let canonical = codec::canonical_json(
        c::OPERATION_DIGEST_DOMAIN,
        &serde_json::to_value(semantic_json::operation(&operation).unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(bytes.as_slice(), canonical.bytes);
    assert_eq!(
        reference.digest,
        schema::digest(&canonical.digest, c::OPERATION_DIGEST_DOMAIN)
    );
    let mut invalid = operation.clone();
    invalid.payload.bindings.insert(
        StandardScalars.pointer("/sql".into()).unwrap(),
        c::ValueExpr::Literal {
            value: c::PublicValue::Integer(StandardScalars.safe_int(7).unwrap()),
        },
    );
    assert!(backend.attest_operation(&invalid).is_err());
    let mut missing = operation.clone();
    missing.payload.template = fixed(
        "migra.data",
        serde_json::json!({"sql":"not in fixed closure"}),
    )
    .reference;
    assert_eq!(
        backend.attest_operation(&missing).err().unwrap().code,
        c::DomainViolationCode::MissingFixedBytes
    );
    assert_eq!(backend.read(&reference).unwrap(), bytes);
}
fn export(diagnostics: &c::Diagnostics) -> Result<w::domain::Diagnostics, SemanticBridgeError> {
    if diagnostics.is_empty() {
        Ok(vec![])
    } else {
        Err(SemanticBridgeError::Unrepresentable)
    }
}
fn frontend_error(_: crate::frontend::FrontendDiagnostic) -> migra_app::foundation::PortError {
    panic!("the fixture only requests builtin metadata")
}
fn fixed(kind: &str, value: Value) -> SchemaValidationBytes {
    let document = codec::canonical_json(
        &format!(
            "migra/{}/1/jcs-rfc8785-v1",
            kind.strip_prefix("migra.").unwrap()
        ),
        &value,
    )
    .unwrap();
    SchemaValidationBytes {
        reference: schema::artifact(kind, &document),
        bytes: document.bytes,
    }
}
fn budget() -> c::ResourceBudget {
    c::ResourceBudget {
        limits: [
            ("schema.bytes", 16_777_216),
            ("schema.documents", 64),
            ("schema.nodes", 65_536),
            ("schema.depth", 64),
            ("schema.regex_backtracks", 1000),
            ("schema.report_bytes", 65_536),
            ("compiler.bytes", 16_777_216),
            ("compiler.objects", 128),
            ("source.files", 64),
            ("source.bytes", 1_048_576),
            ("source.file_bytes", 1_048_576),
            ("authoring.nodes", 65_536),
            ("authoring.depth", 64),
            ("authoring.string_bytes", 262_144),
            ("authoring.steps", 4096),
        ]
        .into_iter()
        .map(|(key, value)| (schema::name(key), value))
        .collect(),
    }
}
fn fixture() -> (
    FixedBackend<Export>,
    c::LockSnapshot,
    c::RecipeIr,
    c::SchemaRef,
    c::SchemaRef,
    c::SchemaRef,
) {
    let frontend = crate::frontend::BuiltinTomlFrontend::new(frontend_error).unwrap();
    let registry = BuiltinRegistry::load(|failure| CodecError {
        code: failure.code,
        diagnostics: vec![],
    })
    .unwrap();
    let mut schemas = frontend.schemas().clone();
    let mut objects = frontend.fixed_bytes();
    let mut policies = vec![];
    for kind in [
        "migra.lock",
        "migra.ir",
        "migra.candidate",
        "migra.operation",
    ] {
        let reference = registry
            .contract(&ContractId {
                kind: kind.into(),
                revision: 1,
            })
            .unwrap();
        let document = codec::canonical_json(
            schema::SCHEMA_DOMAIN,
            &registry.schema_value(reference).unwrap(),
        )
        .unwrap();
        let object = schema::artifact("migra.schema", &document);
        let reference = c::SchemaRef {
            id: schema::name(kind),
            revision: StandardScalars.positive_int(1).unwrap(),
            digest: object.digest.clone(),
        };
        schemas.roots.push(reference.clone());
        policies.push(reference);
        schemas.documents.push(c::ArtifactEntry {
            name: schema::name(&format!("{kind}.schema")),
            artifact: object.clone(),
        });
        objects.push(SchemaValidationBytes {
            reference: object,
            bytes: document.bytes,
        });
    }
    let (compiler, manifest) = crate::compiler::builtin_descriptor();
    objects.push(manifest);
    let reader = semantic_json::reader_profile(frontend.reader()).unwrap();
    let locked = w::commands::LockDocument {
        kind: w::commands::LockDocumentKind::Lock,
        lock_version: 1,
        project_id: w::OpaqueId("project".into()),
        project_config: w::commands::ProjectConfigPins {
            schema_ref: reader.project_config.schema,
            normalizer_ref: reader.project_config.normalizer,
        },
        document_profiles: reader.documents,
        compiler: semantic_json::component(&compiler).unwrap(),
        writers: vec![],
        profiles: vec![],
        schemas: semantic_json::schema_closure(&schemas).unwrap(),
        operations: vec![],
        cli: None,
    };
    let locked = fixed("migra.lock", serde_json::to_value(locked).unwrap());
    let lock = c::LockSnapshot {
        artifact: locked.reference.clone(),
        bytes: locked.bytes.clone(),
        revision: StandardScalars
            .revision("local-lock-observation".into())
            .unwrap(),
        project_id: StandardScalars.identity("project".into()).unwrap(),
        project_config: frontend.reader().project_config.clone(),
        document_profiles: frontend.reader().documents.clone(),
        compiler,
        writers: vec![],
        profiles: vec![],
        schemas: schemas.clone(),
        operations: vec![],
    };
    objects.push(locked);
    let backend = FixedBackend::new(
        frontend.reader().clone(),
        schemas,
        objects,
        budget(),
        export as Export,
    )
    .unwrap();
    let recipe = c::RecipeIr {
        kind: c::RecipeKind::MigraIr,
        ir_version: StandardScalars.positive_int(1).unwrap(),
        context: c::CandidateContext::Graph {
            project_id: StandardScalars.identity("project".into()).unwrap(),
            graph_id: StandardScalars.identity("main".into()).unwrap(),
        },
        change_id: StandardScalars.identity("initial".into()).unwrap(),
        resources: vec![],
        inputs: vec![],
        secrets: vec![],
        steps: vec![],
        obligations: vec![],
        reverse: vec![],
    };
    (
        backend,
        lock,
        recipe,
        policies[0].clone(),
        policies[1].clone(),
        policies[2].clone(),
    )
}
#[test]
fn actual_fixed_bytes_and_issued_proofs_reach_core_validation() {
    let (backend, lock, recipe, lock_schema, recipe_schema, candidate_schema) = fixture();
    let lock_proof = backend.attest(&lock_schema, &lock.artifact).unwrap();
    assert_eq!(lock_proof.claims().subject, &lock.artifact);
    let (recipe_ref, _) = backend
        .project(c::FixedProjection::Recipe(&recipe))
        .unwrap();
    let recipe_proof = backend.attest(&recipe_schema, &recipe_ref).unwrap();
    assert!(
        backend
            .fixed_bytes()
            .iter()
            .any(|object| object.reference == *recipe_proof.claims().report)
    );
    let policy = c::ValidationPolicy {
        validator: backend.validator().clone(),
        lock_schema,
        recipe_schema,
        candidate_schema,
        source_budget: c::ResourceBudget {
            limits: BTreeMap::new(),
        },
    };
    let semantics = c::StandardDomainSemantics::new(backend, policy).unwrap();
    let lock = semantics
        .validate_lock_projection(lock, vec![lock_proof])
        .unwrap();
    let recipe = semantics
        .validate_recipe(recipe, &lock, vec![recipe_proof])
        .unwrap();
    assert_eq!(recipe.get().change_id.as_str(), "initial");
}

#[test]
fn admitted_lock_decodes_losslessly_with_original_cli_pin_and_explicit_reader_defaults() {
    let (backend, lock, _, _, _, _) = fixture();
    let mut document = semantic_json::lock(&lock).unwrap();
    let pin_fixture: Value = serde_json::from_str(include_str!(
        "../../../migra-contracts/fixtures/lock-document-v1.json"
    ))
    .unwrap();
    document.cli = Some(serde_json::from_value(pin_fixture["cli"].clone()).unwrap());
    let fixed = fixed("migra.lock", serde_json::to_value(&document).unwrap());
    let reference = semantic_json::artifact_ref(&fixed.reference).unwrap();
    let revision = w::Revision("original-native-observation".into());
    let native = w::raw_core::lock(
        &document,
        &reference,
        &fixed.bytes,
        &revision,
        &backend.reader,
    )
    .unwrap();
    assert_eq!(native.bytes, fixed.bytes);
    assert_eq!(semantic_json::lock(&native).unwrap(), document);
    assert_eq!(
        native.project_config.defaults,
        backend.reader.project_config.defaults
    );
    assert_eq!(native.revision.as_str(), revision.0);
    let mut wrong_reader = backend.reader.clone();
    wrong_reader.project_config.schema.id = schema::name("wrong-reader");
    assert!(
        w::raw_core::lock(
            &document,
            &reference,
            &fixed.bytes,
            &revision,
            &wrong_reader
        )
        .is_err()
    );
    let mut wrong_bytes = fixed.bytes.clone();
    wrong_bytes.push(b' ');
    assert!(
        w::raw_core::lock(
            &document,
            &reference,
            &wrong_bytes,
            &revision,
            &backend.reader
        )
        .is_err()
    );
    let mut wrong_claim = document.clone();
    wrong_claim.project_id = w::OpaqueId("other-project".into());
    assert!(
        w::raw_core::lock(
            &wrong_claim,
            &reference,
            &fixed.bytes,
            &revision,
            &backend.reader
        )
        .is_err()
    );
}
#[test]
fn proofs_cannot_be_reused_for_changed_recipes_or_unbound_defaults() {
    let (backend, mut lock, mut recipe, lock_schema, recipe_schema, candidate_schema) = fixture();
    let original = lock.project_config.defaults.clone();
    lock.project_config.defaults = lock.compiler.manifest.clone();
    assert_eq!(
        backend
            .project(c::FixedProjection::Lock(&lock))
            .unwrap_err()
            .code,
        c::DomainViolationCode::UnsupportedSemantics
    );
    lock.project_config.defaults = original;
    let lock_proof = backend.attest(&lock_schema, &lock.artifact).unwrap();
    let (reference, _) = backend
        .project(c::FixedProjection::Recipe(&recipe))
        .unwrap();
    let proof = backend.attest(&recipe_schema, &reference).unwrap();
    recipe.change_id = StandardScalars.identity("changed".into()).unwrap();
    let policy = c::ValidationPolicy {
        validator: backend.validator().clone(),
        lock_schema,
        recipe_schema,
        candidate_schema,
        source_budget: c::ResourceBudget {
            limits: BTreeMap::new(),
        },
    };
    let semantics = c::StandardDomainSemantics::new(backend, policy).unwrap();
    let lock = semantics
        .validate_lock_projection(lock, vec![lock_proof])
        .unwrap();
    assert_eq!(
        semantics
            .validate_recipe(recipe, &lock, vec![proof])
            .unwrap_err()
            .code,
        c::DomainViolationCode::MissingFixedBytes
    );
}
#[test]
fn content_projection_replays_and_byte_corruption_is_rejected() {
    let (backend, _, recipe, _, _, _) = fixture();
    let first = backend
        .project(c::FixedProjection::Recipe(&recipe))
        .unwrap();
    let count = backend.fixed_bytes().len();
    assert_eq!(
        backend
            .project(c::FixedProjection::Recipe(&recipe))
            .unwrap(),
        first
    );
    assert_eq!(backend.fixed_bytes().len(), count);
    let mut corrupt = first.1;
    corrupt.push(b' ');
    let failure = backend.remember(first.0, corrupt).unwrap_err();
    assert_eq!(failure.code, c::DomainViolationCode::DigestMismatch);
    let details = &failure.diagnostics[0].redacted_details;
    assert!(details[&schema::name("expected.digest")].starts_with("sha256:"));
    assert!(details[&schema::name("observed.digest")].starts_with("sha256:"));
    assert_ne!(
        details[&schema::name("expected.digest")],
        details[&schema::name("observed.digest")]
    );
    assert_eq!(backend.fixed_bytes().len(), count);
}

fn snapshot(backend: &FixedBackend<Export>, lock: c::LockSnapshot) -> c::CompilationSnapshot {
    let bytes = b"kind='migra.change'\ndsl_version=1\nchange_id='initial'\nresources=[]\ninputs=[]\nsteps=[]\nobligations=[]\n".to_vec();
    let file_digest = backend
        .digest_bytes(&schema::name("migra/source/document/1"), &bytes)
        .unwrap();
    let path = StandardScalars.virtual_path("change.toml".into()).unwrap();
    let mut source = c::SourceSnapshot {
        files: vec![c::SourceFile {
            path: path.clone(),
            role: c::SourceRole::Document,
            bytes,
            digest: file_digest.clone(),
        }],
        entry: path,
        source_digest: file_digest.clone(),
        source_revision: StandardScalars.revision("capture:original".into()).unwrap(),
    };
    source.source_digest = backend
        .project(c::FixedProjection::SourceClosure(&source))
        .unwrap()
        .0
        .digest;
    let mut snapshot = c::CompilationSnapshot {
        source,
        project_id: lock.project_id.clone(),
        graph_id: StandardScalars.identity("main".into()).unwrap(),
        lock,
        build_inputs: vec![],
        base_candidate: None,
        snapshot_digest: file_digest,
    };
    snapshot.snapshot_digest = backend
        .project(c::FixedProjection::Compilation(&snapshot))
        .unwrap()
        .0
        .digest;
    snapshot
}
fn assembly_error(error: c::DomainViolation) -> migra_app::foundation::PortError {
    migra_app::foundation::PortError {
        code: if error.code == c::DomainViolationCode::DigestMismatch {
            c::ErrorCode::IntegrityFailed
        } else {
            c::ErrorCode::InvalidInput
        },
        diagnostics: error.diagnostics,
        retry: c::Retry::Never,
        phase: c::Phase::BeforeDispatch,
    }
}
#[test]
fn assembler_returns_a_real_core_validated_candidate_without_publishing() {
    use crate::CandidateAssembler;
    let (backend, lock, recipe, lock_schema, recipe_schema, candidate_schema) = fixture();
    let snapshot = snapshot(&backend, lock);
    let policy = c::ValidationPolicy {
        validator: backend.validator().clone(),
        lock_schema,
        recipe_schema,
        candidate_schema,
        source_budget: c::ResourceBudget {
            limits: [
                ("source.files", 16),
                ("source.bytes", 65536),
                ("source.file_bytes", 65536),
            ]
            .into_iter()
            .map(|(key, value)| (schema::name(key), value))
            .collect(),
        },
    };
    let semantics = c::StandardDomainSemantics::new(
        &backend,
        c::ValidationPolicy {
            validator: policy.validator.clone(),
            lock_schema: policy.lock_schema.clone(),
            recipe_schema: policy.recipe_schema.clone(),
            candidate_schema: policy.candidate_schema.clone(),
            source_budget: policy.source_budget.clone(),
        },
    )
    .unwrap();
    let locked = semantics
        .validate_lock_projection(
            snapshot.lock.clone(),
            vec![
                backend
                    .attest(&policy.lock_schema, &snapshot.lock.artifact)
                    .unwrap(),
            ],
        )
        .unwrap();
    let (reference, _) = backend
        .project(c::FixedProjection::Recipe(&recipe))
        .unwrap();
    let recipe = semantics
        .validate_recipe(
            recipe,
            &locked,
            vec![backend.attest(&policy.recipe_schema, &reference).unwrap()],
        )
        .unwrap();
    let assembler = crate::assembly::BuiltinAssembler::new(&backend, &policy, assembly_error);
    let candidate = assembler
        .assemble(crate::AssemblyInput {
            snapshot: snapshot.clone(),
            recipe: recipe.clone(),
            lowerings: vec![],
            writer_attempt: None,
            budget: budget(),
        })
        .unwrap();
    assert_eq!(
        candidate.manifest.source_digest,
        snapshot.source.source_digest
    );
    assert_eq!(
        candidate.manifest.provenance.kind.as_str(),
        "migra.provenance"
    );
    assert!(
        backend
            .fixed_bytes()
            .iter()
            .any(|object| object.reference == candidate.candidate)
    );
    let lowering = c::LoweredOperations {
        recipe: recipe.get().clone(),
        assets: vec![],
        source_map: vec![],
        determinism: c::Determinism::Deterministic { inputs: vec![] },
        generated_blobs: vec![c::BlobBytes {
            reference: c::BlobRef {
                digest: backend
                    .digest_bytes(&schema::name("migra/blob/1/raw-sha256"), b"original")
                    .unwrap(),
                byte_length: 8,
            },
            bytes: b"changed!".to_vec(),
        }],
    };
    let error = assembler
        .assemble(crate::AssemblyInput {
            snapshot,
            recipe,
            lowerings: vec![lowering],
            writer_attempt: None,
            budget: budget(),
        })
        .unwrap_err();
    assert_eq!(error.code, c::ErrorCode::IntegrityFailed);
}

fn compile_error(failure: crate::compiler::CompileFailure) -> migra_app::foundation::PortError {
    migra_app::foundation::PortError {
        code: c::ErrorCode::InvalidInput,
        diagnostics: failure
            .domain
            .map(|error| error.diagnostics)
            .unwrap_or_default(),
        retry: c::Retry::Never,
        phase: c::Phase::BeforeDispatch,
    }
}

#[test]
fn external_writer_can_add_verified_assets_only_to_the_original_recipe() {
    use migra_app::{
        authoring::{CompileOutcome, CompileRequest},
        foundation::CallContext,
    };
    let (previous, mut lock, recipe, lock_schema, recipe_schema, candidate_schema) = fixture();
    let mut locked = semantic_json::lock(&lock).unwrap();
    let writer_schema = fixed("migra.schema", json!({"type":"object"}));
    let schema_ref = c::SchemaRef {
        id: schema::name("fixture.writer-output"),
        revision: StandardScalars.positive_int(1).unwrap(),
        digest: writer_schema.reference.digest.clone(),
    };
    lock.schemas.roots.push(schema_ref.clone());
    lock.schemas.documents.push(c::ArtifactEntry {
        name: schema::name("fixture.writer-output.schema"),
        artifact: writer_schema.reference.clone(),
    });
    let writer = c::WriterBinding {
        id: StandardScalars.identity("fixture-external".into()).unwrap(),
        kind: c::WriterKind::External,
        component: lock.compiler.clone(),
        input_schema: schema_ref.clone(),
        output_schema: schema_ref,
        allowed_effects: vec![],
    };
    locked.writers.push(w::domain::WriterBinding {
        id: w::OpaqueId("fixture-external".into()),
        kind: w::domain::WriterKind::External,
        component: semantic_json::component(&writer.component).unwrap(),
        input_schema: semantic_json::schema_ref(&writer.input_schema).unwrap(),
        output_schema: semantic_json::schema_ref(&writer.output_schema).unwrap(),
        allowed_effects: vec![],
    });
    lock.writers.push(writer.clone());
    locked.schemas = semantic_json::schema_closure(&lock.schemas).unwrap();
    let replacement = fixed("migra.lock", serde_json::to_value(locked).unwrap());
    lock.artifact = replacement.reference.clone();
    lock.bytes = replacement.bytes.clone();
    let blob = json!({"digest":w::codec::sha256(b"migra"),"byte_length":"5"});
    let output_document = json!({
        "recipe":semantic_json::recipe(&recipe).unwrap(),
        "assets":[{"path":"generated.txt","media_type":"text/plain","blob":blob,"sensitivity":"public"}],
        "source_map":[],
        "determinism":{"kind":"deterministic","inputs":[]},
        "generated_blobs":[{"ref":blob,"bytes":"bWlncmE="}]
    });
    let output = fixed("migra.data", output_document.clone());
    let evidence = fixed("migra.data", json!({"fixture":"authorized writer exit"}));
    let output_ref = output.reference.clone();
    let evidence_ref = evidence.reference.clone();
    let backend = FixedBackend::new(
        previous.reader.clone(),
        lock.schemas.clone(),
        previous
            .fixed_bytes()
            .into_iter()
            .chain([writer_schema, replacement, output, evidence])
            .collect(),
        budget(),
        export as Export,
    )
    .unwrap();
    let frontend = crate::frontend::BuiltinTomlFrontend::new(frontend_error).unwrap();
    let snapshot = snapshot(&backend, lock);
    let policy = c::ValidationPolicy {
        validator: backend.validator().clone(),
        lock_schema,
        recipe_schema,
        candidate_schema,
        source_budget: c::ResourceBudget {
            limits: budget()
                .limits
                .into_iter()
                .filter(|(key, _)| key.as_str().starts_with("source."))
                .collect(),
        },
    };
    let lowering = crate::lowering::FixedInputs::default();
    let compiler = crate::compiler::ChangeCompiler::new(
        &frontend,
        &backend,
        &lowering,
        &policy,
        compile_error,
    );
    let raw: w::domain::LoweredOperations = serde_json::from_value(output_document).unwrap();
    let output = w::raw_core::writer_lowering(
        &raw,
        &mut w::raw_core::ValueBudget {
            nodes: 1000,
            max_depth: 16,
            string_bytes: 4096,
        },
    )
    .unwrap();
    let attempt = c::WriterAttemptRef {
        attempt_id: StandardScalars
            .identity("fixture-writer-attempt".into())
            .unwrap(),
        request_id: StandardScalars
            .identity("fixture-writer-request".into())
            .unwrap(),
        snapshot: snapshot.snapshot_digest.clone(),
        writer,
        output: output_ref,
        evidence: vec![evidence_ref],
    };
    let request = |attempt, output| CompileRequest {
        context: CallContext {
            correlation_id: StandardScalars.identity("fixture-compile".into()).unwrap(),
            deadline: None,
            budget: budget(),
        },
        snapshot: snapshot.clone(),
        writer: c::WriterInput::ExternalOutput {
            attempt: Box::new(attempt),
            output: Box::new(output),
        },
    };
    let bundle = match compiler.compile(request(attempt.clone(), output.clone())) {
        CompileOutcome::Compiled { bundle, .. } => bundle,
        CompileOutcome::Rejected { error } => panic!("bound writer output rejected: {error:?}"),
        CompileOutcome::WriterRequired { .. } => panic!("the supplied writer output was ignored"),
    };
    assert_eq!(bundle.manifest.writer_attempt, Some(attempt.clone()));
    assert_eq!(bundle.manifest.assets[0].path.as_str(), "generated.txt");
    let mut altered = output.clone();
    altered.generated_blobs[0].bytes = b"other".to_vec();
    assert!(matches!(
        compiler.compile(request(attempt.clone(), altered)),
        CompileOutcome::Rejected { .. }
    ));
    let mut wrong = attempt;
    wrong.snapshot = previous.reader.project_config.defaults.digest.clone();
    assert!(matches!(
        compiler.compile(request(wrong, output)),
        CompileOutcome::Rejected { .. }
    ));
}

#[test]
fn frozen_static_compilation_uses_the_unmodified_initial_lock() {
    use crate::static_compile::{self, FrozenChange, FrozenFile};
    use migra_app::foundation::CallContext;

    let template = crate::initialization::BuiltinProjectTemplate::new().unwrap();
    let project = StandardScalars.identity("local-project".into()).unwrap();
    let prepared = template.prepare(&project, "local", None).unwrap();
    let frontend = crate::frontend::BuiltinTomlFrontend::new(frontend_error).unwrap();
    let lock_bytes = &prepared
        .files()
        .iter()
        .find(|file| file.path.segments == ["migra.lock.json"])
        .unwrap()
        .bytes;
    let lock = w::raw_core::lock(
        prepared.lock(),
        &semantic_json::artifact_ref(prepared.lock_artifact()).unwrap(),
        lock_bytes,
        &w::Revision("source:original-lock".into()),
        frontend.reader(),
    )
    .unwrap();
    let entry = StandardScalars.virtual_path("change.toml".into()).unwrap();
    let schema = lock
        .schemas
        .roots
        .iter()
        .find(|schema| schema.id.as_str() == "migra.change")
        .unwrap();
    let lowering = crate::lowering::FixedInputs {
        schemas: [(schema.id.as_str().into(), schema.clone())].into(),
        ..Default::default()
    };
    let parameter_type = c::TypeRef {
        schema: schema.clone(),
        pointer: StandardScalars
            .pointer("/$defs/ChangeDocument/properties/description".into())
            .unwrap(),
    };
    let build = |comment: &str, parameter: Option<&str>| {
        let mut bytes = format!(
            "kind='migra.change'\ndsl_version=1\nchange_id='initial'\nresources=[]\nsteps=[]\nobligations=[]\n{comment}\n"
        );
        let build_inputs = if let Some(parameter) = parameter {
            bytes.push_str("[[inputs]]\nname='label'\nphase='build'\nrequired=true\ntype={schema='migra.change',pointer='/$defs/ChangeDocument/properties/description'}\n");
            vec![c::CompileInput {
                name: schema::name("label"),
                r#type: parameter_type.clone(),
                value: c::ValueExpr::Literal {
                    value: c::PublicValue::String(parameter.into()),
                },
            }]
        } else {
            bytes.push_str("inputs=[]\n");
            vec![]
        };
        static_compile::compile(
            &frontend,
            static_compile::StaticCompileRequest {
                reader: frontend.reader().clone(),
                change: FrozenChange {
                    entry: entry.clone(),
                    files: vec![FrozenFile {
                        path: entry.clone(),
                        role: c::SourceRole::Document,
                        bytes: bytes.into_bytes(),
                    }],
                    source_revision: StandardScalars.revision("capture:original".into()).unwrap(),
                    lock: lock.clone(),
                    graph_id: StandardScalars.identity("migration-graph".into()).unwrap(),
                    build_inputs,
                    base_candidate: None,
                },
                fixed: template.fixed_bytes(),
                lowering: &lowering,
                context: CallContext {
                    correlation_id: StandardScalars.identity("static-build".into()).unwrap(),
                    deadline: None,
                    budget: budget(),
                },
            },
            export,
            compile_error,
            assembly_error,
        )
        .unwrap()
    };
    let first = build("", None);
    assert_eq!(first.bundle.manifest.lock, lock.artifact);
    assert_eq!(first.bundle.manifest.schemas, lock.schemas.roots);
    for required in [
        &first.bundle.candidate,
        &first.bundle.manifest.ir,
        &first.bundle.manifest.source,
        &first.bundle.manifest.provenance,
        &first.bundle.manifest.lock,
    ] {
        assert!(
            first
                .objects
                .iter()
                .any(|object| &object.reference == required)
        );
    }
    assert_eq!(first.bundle.candidate, build("", None).bundle.candidate);
    assert_ne!(
        first.bundle.candidate,
        build("# changed raw source\n", None).bundle.candidate
    );
    let fixed = build("", Some("alpha"));
    let changed = build("", Some("beta"));
    assert_ne!(fixed.bundle.candidate, changed.bundle.candidate);
    assert_eq!(
        fixed.bundle.ir.inputs[0].default,
        Some(c::ValueExpr::Literal {
            value: c::PublicValue::String("alpha".into()),
        })
    );
}

#[test]
fn actual_toml_entry_compiles_through_lowering_proofs_and_candidate_assembly() {
    use migra_app::{
        authoring::{CompileOutcome, CompileRequest},
        foundation::CallContext,
    };
    let (backend, lock, _, lock_schema, recipe_schema, candidate_schema) = fixture();
    let snapshot = snapshot(&backend, lock);
    let frontend = crate::frontend::BuiltinTomlFrontend::new(frontend_error).unwrap();
    let policy = c::ValidationPolicy {
        validator: backend.validator().clone(),
        lock_schema,
        recipe_schema,
        candidate_schema,
        source_budget: c::ResourceBudget {
            limits: [
                ("source.files", 64),
                ("source.bytes", 1_048_576),
                ("source.file_bytes", 1_048_576),
            ]
            .into_iter()
            .map(|(key, value)| (schema::name(key), value))
            .collect(),
        },
    };
    let lowering = crate::lowering::FixedInputs::default();
    let compiler = crate::compiler::ChangeCompiler::new(
        &frontend,
        &backend,
        &lowering,
        &policy,
        compile_error,
    );
    let request = |snapshot| CompileRequest {
        context: CallContext {
            correlation_id: StandardScalars
                .identity("compile-invocation".into())
                .unwrap(),
            deadline: None,
            budget: budget(),
        },
        snapshot,
        writer: c::WriterInput::StaticOnly,
    };
    let bundle = match compiler.compile(request(snapshot.clone())) {
        CompileOutcome::Compiled { bundle, .. } => bundle,
        _ => panic!("the actual fixed TOML source did not compile"),
    };
    assert_eq!(bundle.ir.change_id.as_str(), "initial");
    let check_request = |graph_id| migra_app::authoring::CheckRequest {
        context: request(snapshot.clone()).context,
        snapshot: snapshot.source.clone(),
        entry: snapshot.source.entry.clone(),
        reader: c::ReaderSelection::Locked {
            profile: c::ReaderProfile {
                project_config: snapshot.lock.project_config.clone(),
                documents: snapshot.lock.document_profiles.clone(),
            },
            lock: snapshot.lock.artifact.clone(),
        },
        lock: Some(snapshot.lock.clone()),
        schemas: snapshot.lock.schemas.clone(),
        graph_id,
        build_inputs: vec![],
    };
    let checked = compiler
        .check(check_request(Some(snapshot.graph_id.clone())))
        .unwrap();
    assert!(checked.locked);
    assert_eq!(checked.checked_snapshot, snapshot.source.source_digest);
    assert_eq!(checked.documents.len(), 1);
    for layer in &checked.layers {
        assert_eq!(
            layer.status,
            if matches!(
                layer.layer,
                c::CheckLayer::NativeRuntime
                    | c::CheckLayer::LiveTarget
                    | c::CheckLayer::ExternalWriter
            ) {
                c::LayerStatus::NotChecked
            } else {
                c::LayerStatus::Passed
            }
        );
    }
    let metadata = compiler.check(check_request(None)).unwrap();
    let port: &dyn migra_app::authoring::AuthoringPort = &compiler;
    for bytes in [
        include_bytes!("../../fixtures/project.toml").as_slice(),
        include_bytes!("../../fixtures/change.toml").as_slice(),
        include_bytes!("../../fixtures/fragment.toml").as_slice(),
        include_bytes!("../../fixtures/values.toml").as_slice(),
        include_bytes!("../../fixtures/rollout.targets.toml").as_slice(),
        include_bytes!("../../fixtures/labels.migra-test.toml").as_slice(),
    ] {
        let mut check = check_request(None);
        check.snapshot.files[0].bytes = bytes.to_vec();
        check.snapshot.files[0].digest = backend
            .digest_bytes(&schema::name("migra/source/document/1"), bytes)
            .unwrap();
        check.snapshot.source_digest = backend
            .project(c::FixedProjection::SourceClosure(&check.snapshot))
            .unwrap()
            .0
            .digest;
        let source = check.snapshot.clone();
        let expected = source.files[0].clone();
        let context = check.context.clone();
        let reader = check.reader.clone();
        let schemas = check.schemas.clone();
        let checked = port.check(check).unwrap();
        if checked.documents[0].kind != c::DocumentKind::Change {
            let mut inappropriate = check_request(Some(snapshot.graph_id.clone()));
            inappropriate.snapshot = source.clone();
            assert!(port.check(inappropriate).is_err());
        }
        assert_eq!(checked.checked_snapshot, source.source_digest);
        assert!(
            checked
                .layers
                .iter()
                .filter(|layer| matches!(
                    layer.layer,
                    c::CheckLayer::StaticSemantics
                        | c::CheckLayer::OperationPayload
                        | c::CheckLayer::LiveTarget
                ))
                .all(|layer| layer.status == c::LayerStatus::NotChecked)
        );
        let parsed = port
            .parse(migra_app::authoring::ParseRequest {
                context: context.clone(),
                source: expected.clone(),
                expected_kind: checked.documents[0].kind,
                reader: reader.clone(),
                schemas: schemas.clone(),
            })
            .unwrap();
        let formatted = port
            .format(migra_app::authoring::FormatRequest {
                context: context.clone(),
                document: parsed,
                source_revision: source.source_revision.clone(),
                formatter: frontend.formatter().clone(),
                schemas: schemas.clone(),
            })
            .unwrap();
        assert_eq!(formatted.normalized_before, formatted.normalized_after);
        let profile = match &reader {
            c::ReaderSelection::Locked { profile, .. }
            | c::ReaderSelection::BuiltinBaseline { profile, .. } => profile.clone(),
        };
        let upgrade = || migra_app::authoring::UpgradeRequest {
            context: context.clone(),
            snapshot: source.clone(),
            reader: reader.clone(),
            target: profile.clone(),
            transformer: crate::compiler::builtin_upgrade_descriptor().0,
            schemas: schemas.clone(),
            destination_root: StandardScalars.virtual_path("proposed".into()).unwrap(),
        };
        let report = port.upgrade(upgrade()).unwrap();
        assert_eq!(report.original_snapshot, source.source_digest);
        assert_eq!(report.sources[0].bytes, expected.bytes);
        assert_eq!(report.sources[0].digest, expected.digest);
        assert_eq!(report.sources[0].path.as_str(), "proposed/change.toml");
        assert!(report.requires_new_candidate && report.proposed_lock.is_none());
        let mut unsupported = upgrade();
        unsupported.transformer.version = "unimplemented".into();
        assert!(port.upgrade(unsupported).is_err());
        let mut unsupported = upgrade();
        unsupported.target.documents.clear();
        assert!(port.upgrade(unsupported).is_err());
        let mut bounded = upgrade();
        bounded
            .context
            .budget
            .limits
            .insert(schema::name("source.bytes"), 0);
        assert!(port.upgrade(bounded).is_err());
    }
    assert!(
        metadata
            .layers
            .iter()
            .filter(|layer| matches!(
                layer.layer,
                c::CheckLayer::StaticSemantics | c::CheckLayer::OperationPayload
            ))
            .all(|layer| layer.status == c::LayerStatus::NotChecked)
    );
    let mut stale = check_request(Some(snapshot.graph_id.clone()));
    stale.snapshot.files[0].bytes.push(b' ');
    assert!(compiler.check(stale).is_err());
    let mut mismatched = check_request(None);
    mismatched.schemas.roots.clear();
    assert!(compiler.check(mismatched).is_err());
    let mut missing = check_request(Some(snapshot.graph_id.clone()));
    missing.lock = None;
    assert!(compiler.check(missing).is_err());
    let mut with_asset = snapshot.clone();
    let asset_bytes = vec![42; 1024];
    let domain = with_asset.source.files[0].digest.domain().clone();
    with_asset.source.files.push(c::SourceFile {
        path: StandardScalars.virtual_path("extra.bin".into()).unwrap(),
        role: c::SourceRole::Dataset,
        digest: backend.digest_bytes(&domain, &asset_bytes).unwrap(),
        bytes: asset_bytes,
    });
    with_asset.source.source_digest = backend
        .project(c::FixedProjection::SourceClosure(&with_asset.source))
        .unwrap()
        .0
        .digest;
    with_asset.snapshot_digest = backend
        .project(c::FixedProjection::Compilation(&with_asset))
        .unwrap()
        .0
        .digest;
    assert!(matches!(
        compiler.compile(request(with_asset.clone())),
        CompileOutcome::Compiled { .. }
    ));
    let entry_bytes = snapshot
        .source
        .files
        .iter()
        .map(|file| file.bytes.len() as u64)
        .sum::<u64>();
    let mut limited = request(with_asset);
    limited
        .context
        .budget
        .limits
        .insert(schema::name("source.bytes"), entry_bytes + 1);
    assert!(
        matches!(compiler.compile(limited), CompileOutcome::Rejected { error }
        if error.diagnostics.iter().any(|d| d.code.as_str() == "migra.input.budget_exceeded"))
    );
    assert_eq!(
        bundle.manifest.compiler,
        crate::compiler::builtin_descriptor().0
    );
    let mut changed = snapshot.clone();
    changed.graph_id = StandardScalars.identity("different-graph".into()).unwrap();
    assert!(matches!(
        compiler.compile(request(changed)),
        CompileOutcome::Rejected { .. }
    ));
    let mut changed = snapshot;
    changed.lock.compiler.version = "999.0.0".into();
    assert!(matches!(
        compiler.compile(request(changed)),
        CompileOutcome::Rejected { .. }
    ));
}
