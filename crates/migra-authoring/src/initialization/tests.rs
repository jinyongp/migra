use super::*;
fn template() -> BuiltinProjectTemplate {
    BuiltinProjectTemplate::new().unwrap_or_else(|_| panic!("shipped template"))
}
fn id(value: &str) -> c::ProjectId {
    StandardScalars.identity(value.into()).unwrap()
}

#[test]
fn initial_config_is_versionless_empty_and_injection_safe_with_an_exact_provisional_lock() {
    let template = template();
    let project = template
        .prepare(
            &id("selected-project"),
            "registered-store",
            Some("고객/Preview\nkind = \"migra.change\"\n"),
        )
        .unwrap_or_else(|_| panic!("prepare"));
    assert_eq!(project.files.len(), 2);
    assert_eq!(project.files[0].path.segments, ["migra.toml"]);
    assert_eq!(project.files[1].path.segments, ["migra.lock.json"]);
    let config = toml::read(&project.files[0].bytes, Default::default()).unwrap();
    let w::documents::AuthoredDocument::Project(document) = config.document else {
        panic!("project document")
    };
    assert_eq!(document.project_id.0, "selected-project");
    assert_eq!(document.store_ref.0, "registered-store");
    assert!(
        document.sources.is_empty()
            && document.scopes.is_empty()
            && document.graphs.is_empty()
            && document.environments.is_empty()
            && document.adapters.is_empty()
            && document.connections.is_empty()
    );
    assert!(config.normalized.get("version").is_none());
    assert!(config.normalized.get("config_version").is_none());
    assert!(config.normalized.get("dsl_version").is_none());
    let lock: LockDocument = serde_json::from_slice(&project.files[1].bytes).unwrap();
    assert_eq!(lock, project.lock);
    assert_eq!(lock.project_id.0, "selected-project");
    assert!(lock.cli.is_none());
    assert_eq!(
        lock.compiler,
        w::semantic_json::component(&crate::compiler::builtin_descriptor().0).unwrap()
    );
    let reader = w::semantic_json::reader_profile(template.frontend.reader()).unwrap();
    assert_eq!(lock.project_config.schema_ref, reader.project_config.schema);
    assert_eq!(
        lock.project_config.normalizer_ref,
        reader.project_config.normalizer
    );
    assert_eq!(lock.document_profiles, reader.documents);
    assert_eq!(
        lock.schemas,
        w::semantic_json::schema_closure(template.frontend.schemas()).unwrap()
    );
    assert!(!project.execution_eligible());
    assert_eq!(project.missing_pins()[0].as_str(), "cli.release");
    let raw: serde_json::Value = serde_json::from_slice(&project.files[1].bytes).unwrap();
    assert!(raw.get("cli").is_none());
    for file in project.files() {
        assert_eq!(
            file.content,
            w::raw_core::blob(&w::BlobRef {
                digest: codec::sha256(&file.bytes),
                byte_length: w::UInt64Decimal(file.bytes.len().to_string())
            })
            .unwrap()
        );
    }
    assert_eq!(
        project.lock_artifact.digest.domain().as_str(),
        "migra/lock/1/jcs-rfc8785-v1"
    );
}

#[test]
fn bytes_are_deterministic_and_names_change_raw_comments_without_changing_locked_semantics() {
    let template = template();
    let first = template
        .prepare(&id("selected-project"), "registered-store", Some("name-A"))
        .unwrap_or_else(|_| panic!("first"));
    let again = template
        .prepare(&id("selected-project"), "registered-store", Some("name-A"))
        .unwrap_or_else(|_| panic!("again"));
    for (first, again) in first.files.iter().zip(again.files) {
        assert_eq!(first.bytes, again.bytes);
        assert_eq!(first.content, again.content);
    }
    let renamed = template
        .prepare(&id("selected-project"), "registered-store", Some("name-B"))
        .unwrap_or_else(|_| panic!("renamed"));
    assert_ne!(first.files[0].content, renamed.files[0].content);
    assert_eq!(first.files[1].bytes, renamed.files[1].bytes);
    assert_eq!(
        toml::read(&first.files[0].bytes, Default::default())
            .unwrap()
            .canonical
            .digest,
        toml::read(&renamed.files[0].bytes, Default::default())
            .unwrap()
            .canonical
            .digest
    );
    let other = template
        .prepare(&id("different-selected-project"), "registered-store", None)
        .unwrap_or_else(|_| panic!("other"));
    assert_ne!(first.lock_artifact, other.lock_artifact);
}

#[test]
fn fixed_profile_assets_have_their_actual_canonical_hashes_and_no_release_pin_is_fabricated() {
    let template = template();
    let registry =
        w::registry::BuiltinRegistry::load(|cause: codec::CodecFailure| w::commands::CodecError {
            code: cause.code,
            diagnostics: vec![],
        })
        .unwrap();
    let codec = w::protocol::ProtocolCodec::new(&registry);
    let assets = template.fixed_bytes();
    assert!(
        assets
            .iter()
            .any(|asset| &asset.reference == template.profile())
    );
    for asset in &assets {
        let reference = w::semantic_json::artifact_ref(&asset.reference).unwrap();
        codec
            .verify_artifact(
                &reference,
                &asset.bytes,
                w::commands::CodecLimits {
                    max_bytes: w::UInt64Decimal("1048576".into()),
                    max_depth: 64,
                    max_items: w::UInt64Decimal("65536".into()),
                },
            )
            .unwrap();
    }
    let profile: serde_json::Value = serde_json::from_slice(&template.profile.bytes).unwrap();
    assert_eq!(profile["cli_release"], "not-selected");
    assert!(profile.get("project_id").is_some());
    assert_eq!(profile["project_id"], "native-reservation");
    assert!(matches!(
        template.prepare(&id("project"), "bad\nstore", None),
        Err(InitialProjectFailure::InvalidInput)
    ));
    assert!(matches!(
        template.prepare(&id("project"), "registered-store", Some("bad\0name")),
        Err(InitialProjectFailure::InvalidInput)
    ));
    assert!(matches!(
        template.prepare(&id(&"x".repeat(4097)), "registered-store", None),
        Err(InitialProjectFailure::InvalidInput)
    ));
}
