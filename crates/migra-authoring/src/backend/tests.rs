use super::*;
use c::DomainSemantics;
type Export = fn(&c::Diagnostics) -> Result<w::domain::Diagnostics, SemanticBridgeError>;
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
    for kind in ["migra.lock", "migra.ir", "migra.candidate"] {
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
    let manifest = fixed(
        "migra.data",
        serde_json::json!({"implementation":"fixture.compiler","version":"1.0.0"}),
    );
    let compiler = c::PinnedComponent {
        id: schema::name("fixture.compiler"),
        version: "1.0.0".into(),
        manifest: manifest.reference.clone(),
        assets: vec![],
    };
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
