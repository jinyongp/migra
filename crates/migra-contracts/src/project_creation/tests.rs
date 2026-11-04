use super::*;
use crate::{OpaqueId, Revision, UInt64Decimal};
fn reference(kind: &str) -> ArtifactRef {
    ArtifactRef {
        kind: kind.into(),
        format_revision: 1,
        digest: codec::sha256(kind.as_bytes()),
        byte_length: UInt64Decimal("19".into()),
    }
}
fn limits() -> CodecLimits {
    CodecLimits {
        max_bytes: UInt64Decimal("1048576".into()),
        max_depth: 64,
        max_items: UInt64Decimal("65536".into()),
    }
}
fn registry() -> BuiltinRegistry<impl Fn(CodecFailure) -> CodecError> {
    BuiltinRegistry::load(|cause| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap()
}
fn catalog() -> ProjectCatalogDescriptor {
    let schema = SchemaRef {
        id: "fixture.catalog".into(),
        revision: 1,
        digest: codec::sha256(b"schema"),
    };
    ProjectCatalogDescriptor {
        kind: ProjectCatalogDescriptorKind::ProjectCatalog,
        format_version: 1,
        project_id: OpaqueId("project-original".into()),
        host_id: OpaqueId("host-original".into()),
        host_authority: reference("migra.data"),
        location: CatalogLocation {
            root_locator: OpaqueId("registered-root".into()),
            relative_name: "state.sqlite".into(),
        },
        profile: CatalogProfile {
            id: OpaqueId("fixture.sqlite".into()),
            format_revision: 1,
            reader_schema: schema.clone(),
            writer_schema: Some(schema.clone()),
            engine_version: "fixture-engine".into(),
            engine_source_id: "fixture-source".into(),
            build_provenance: reference("migra.provenance"),
            fs_profile: OpaqueId("fixture.local-fs".into()),
        },
        creation_operation_id: OpaqueId("native-original-create".into()),
        schemas: crate::domain::SchemaClosure {
            roots: vec![schema.clone()],
            documents: vec![crate::domain::ArtifactEntry {
                name: crate::domain::Name("catalog.schema".into()),
                artifact: ArtifactRef {
                    kind: "migra.schema".into(),
                    format_revision: 1,
                    digest: schema.digest,
                    byte_length: UInt64Decimal("19".into()),
                },
            }],
            supported_vocabularies: vec![],
        },
        creation_revision: Revision("creation-original".into()),
    }
}
fn receipt() -> ProjectCreationReceipt {
    let reservation = ProjectInitializationReservation {
        request_id: OpaqueId("request-original".into()),
        intent_digest: codec::sha256(b"intent"),
        operation_id: OpaqueId("operation-original".into()),
        project_id: OpaqueId("project-original".into()),
        source_root: OpaqueId("source-original".into()),
        host_authority: reference("migra.data"),
        template_profile: reference("migra.provenance"),
        requested_project_id: None,
        name: Some("arbitrary/고객".into()),
    };
    let files = vec![ProjectCreatedFile {
        path: SourcePath {
            segments: vec!["migra.toml".into()],
        },
        blob: crate::BlobRef {
            digest: codec::sha256(b"original source bytes"),
            byte_length: UInt64Decimal("21".into()),
        },
        source_revision: Revision("source-original-revision".into()),
    }];
    let recipe = files
        .iter()
        .map(|file| SourceFileWrite {
            path: file.path.clone(),
            content: file.blob.clone(),
            expected: ExpectedRevision::Absent {},
        })
        .collect::<Vec<_>>();
    let reservation_revision = Revision("reservation-original".into());
    let bound_meaning_digest =
        crate::initialization_journal::files_meaning(&reservation, &reservation_revision, &recipe)
            .unwrap()
            .digest;
    ProjectCreationReceipt {
        kind: ProjectCreationReceiptKind::ProjectCreation,
        format_version: 1,
        reservation,
        reservation_revision,
        bound_meaning_digest,
        catalog: reference("migra.project_catalog"),
        lock: reference("migra.lock"),
        files,
        execution_eligible: false,
        missing_pins: vec!["cli.release".into()],
        completed_at: crate::foundation::Timestamp("2026-11-05T00:00:00Z".into()),
    }
}

#[test]
fn frozen_catalog_and_receipt_round_trip_through_the_independent_fixed_protocol() {
    let registry = registry();
    let codec = ProjectCreationCodec::new(&registry);
    let descriptor = codec.catalog(&catalog(), limits()).unwrap();
    assert_eq!(descriptor.schema().id, "migra.project_catalog");
    let creation = codec.receipt(&receipt(), limits()).unwrap();
    assert_eq!(creation.schema().id, "migra.project_creation");
    let native = ProtocolCodec::new(&registry);
    for frozen in [&descriptor, &creation] {
        let decoded = native
            .verify_artifact(frozen.artifact(), frozen.bytes(), limits())
            .unwrap();
        assert_eq!(decoded.contract, *frozen.schema());
        assert_eq!(
            codec::canonical_json(
                &format!(
                    "migra/{}/1/jcs-rfc8785-v1",
                    frozen.artifact().kind.strip_prefix("migra.").unwrap()
                ),
                &serde_json::from_slice(frozen.bytes()).unwrap()
            )
            .unwrap()
            .digest,
            frozen.artifact().digest
        );
    }
    assert!(
        matches!(creation.document(),ArtifactDocument::ProjectCreation(value) if value.as_ref()==&receipt())
    );
}

#[test]
fn declared_reference_edges_include_catalog_lock_profiles_and_source_blobs_only() {
    let registry = registry();
    let codec = ProjectCreationCodec::new(&registry);
    let mut raw = receipt();
    raw.missing_pins = vec![serde_json::to_string(&reference("migra.release")).unwrap()];
    let frozen = codec.receipt(&raw, limits()).unwrap();
    let references = ProtocolCodec::new(&registry)
        .artifact_references(frozen.artifact(), frozen.bytes(), limits())
        .unwrap();
    assert_eq!(references.len(), 5);
    for reference in [
        &raw.reservation.host_authority,
        &raw.reservation.template_profile,
        &raw.catalog,
        &raw.lock,
    ] {
        assert!(references.contains(&ResourceSubject::Artifact {
            artifact: reference.clone()
        }));
    }
    assert!(references.contains(&ResourceSubject::Blob {
        blob: raw.files[0].blob.clone()
    }));
    assert!(!references.contains(&ResourceSubject::Artifact {
        artifact: reference("migra.release")
    }));
}

#[test]
fn mismatched_bound_files_kinds_eligibility_and_extra_fields_are_rejected() {
    let registry = registry();
    let codec = ProjectCreationCodec::new(&registry);
    let mut wrong = receipt();
    wrong.files[0].blob.digest = codec::sha256(b"changed");
    assert!(codec.receipt(&wrong, limits()).is_err());
    let mut wrong = receipt();
    wrong.files.push(wrong.files[0].clone());
    assert!(codec.receipt(&wrong, limits()).is_err());
    let mut wrong = receipt();
    wrong.catalog.kind = "migra.plan".into();
    assert!(codec.receipt(&wrong, limits()).is_err());
    let mut wrong = receipt();
    wrong.lock.kind = "migra.data".into();
    assert!(codec.receipt(&wrong, limits()).is_err());
    let mut wrong = receipt();
    wrong.execution_eligible = true;
    assert!(codec.receipt(&wrong, limits()).is_err());
    let frozen = codec.receipt(&receipt(), limits()).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(frozen.bytes()).unwrap();
    value["self_authorized"] = serde_json::json!(true);
    let encoded = codec::canonical_json("migra/project_creation/1/jcs-rfc8785-v1", &value).unwrap();
    let artifact = ArtifactRef {
        digest: encoded.digest,
        byte_length: UInt64Decimal(encoded.bytes.len().to_string()),
        ..frozen.artifact().clone()
    };
    assert!(
        ProtocolCodec::new(&registry)
            .verify_artifact(&artifact, &encoded.bytes, limits())
            .is_err()
    );
}

#[test]
fn serialization_budget_stops_before_cloning_or_truncating_large_metadata() {
    let registry = registry();
    let codec = ProjectCreationCodec::new(&registry);
    let mut oversized = catalog();
    oversized.project_id = OpaqueId("x".repeat(2_000_000));
    let mut small = limits();
    small.max_bytes = UInt64Decimal("128".into());
    assert!(matches!(
        codec.catalog(&oversized, small),
        Err(CodecError {
            code: CodecErrorCode::ResourceLimit,
            ..
        })
    ));
    let mut wrong = catalog();
    wrong.format_version = 2;
    assert!(codec.catalog(&wrong, limits()).is_err());
}
