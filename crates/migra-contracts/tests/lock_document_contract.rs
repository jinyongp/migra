#![cfg(feature = "schema")]

use migra_contracts::{
    UInt64Decimal,
    codec::{CodecFailure, canonical_json},
    commands::{
        ArtifactDocument, CodecError, CodecLimits, ContractCodec, ContractId, DecodeRequest,
        LockDocument,
    },
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
};
use serde_json::{Value, json};

fn fixture() -> Value {
    serde_json::from_str(include_str!("../fixtures/lock-document-v1.json")).unwrap()
}

fn validator() -> jsonschema::Validator {
    jsonschema::validator_for(&serde_json::to_value(schemars::schema_for!(LockDocument)).unwrap())
        .unwrap()
}

fn decode_lock(value: &Value) -> Result<ArtifactDocument, CodecError> {
    let registry = BuiltinRegistry::load(|cause: CodecFailure| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap();
    ProtocolCodec::new(&registry)
        .decode_artifact(DecodeRequest {
            contract: ContractId {
                kind: "migra.lock".into(),
                revision: 1,
            },
            bytes: &serde_json::to_vec(value).unwrap(),
            limits: CodecLimits {
                max_bytes: UInt64Decimal("1048576".into()),
                max_depth: 64,
                max_items: UInt64Decimal("10000".into()),
            },
        })
        .map(|decoded| decoded.value)
}

#[test]
fn full_lock_document_roundtrips_all_independently_pinned_fields() {
    let original = fixture();
    let validator = validator();
    let errors = validator
        .iter_errors(&original)
        .map(|error| error.to_string())
        .collect::<Vec<_>>();
    assert!(errors.is_empty(), "{errors:?}");
    let document: LockDocument = serde_json::from_value(original.clone()).unwrap();
    assert_eq!(serde_json::to_value(&document).unwrap(), original);
    let selected = decode_lock(&original).unwrap();
    assert!(matches!(selected, ArtifactDocument::Lock(_)));
    assert_eq!(serde_json::to_value(selected).unwrap(), original);
    assert_eq!(original["project_config"]["schema_ref"]["revision"], 1);
    assert_eq!(
        original["project_config"]["normalizer_ref"]["version"],
        "1.0.0"
    );
    assert_eq!(original["compiler"]["version"], "1.0.0");
    assert_eq!(original["profiles"][0]["adapter_id"], "postgres");
    assert_eq!(original["cli"]["version"], "1.2.3");
    assert_eq!(original["cli"]["platforms"].as_array().unwrap().len(), 2);
    for projection_only in ["artifact", "bytes", "revision"] {
        assert!(original.get(projection_only).is_none());
    }
    assert!(serde_json::from_value::<migra_contracts::domain::LockSnapshot>(original).is_err());
}

#[test]
fn lock_rejects_projection_host_state_unknown_fields_and_unsupported_formats() {
    let original = fixture();
    let validator = validator();
    for (field, value) in [
        ("kind", json!("migra.project")),
        ("lock_version", json!(2)),
        ("lock_version", json!(0)),
        ("cli", Value::Null),
        (
            "artifact",
            json!({"kind":"migra.lock","format_revision":1,"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","byte_length":"1"}),
        ),
        ("bytes", json!("e30=")),
        ("revision", json!("lock-r7")),
        ("installation_id", json!("host-only")),
        ("executable_path", json!("/home/user/.local/bin/migra")),
        ("unknown_future_pin", json!({"version":"1.0.0"})),
    ] {
        let mut invalid = original.clone();
        invalid[field] = value;
        assert!(!validator.is_valid(&invalid), "accepted {field}");
    }
    for required in [
        "kind",
        "lock_version",
        "project_id",
        "project_config",
        "document_profiles",
        "compiler",
        "writers",
        "profiles",
        "schemas",
        "operations",
    ] {
        let mut invalid = original.clone();
        invalid.as_object_mut().unwrap().remove(required);
        assert!(!validator.is_valid(&invalid), "missing {required}");
    }
    let mut old_projection = original.clone();
    old_projection.as_object_mut().unwrap().remove("kind");
    old_projection
        .as_object_mut()
        .unwrap()
        .remove("lock_version");
    old_projection["artifact"] = json!({"kind":"migra.lock","format_revision":1,"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","byte_length":"1"});
    old_projection["bytes"] = json!("e30=");
    old_projection["revision"] = json!("lock-r7");
    assert!(!validator.is_valid(&old_projection));
    assert!(decode_lock(&old_projection).is_err());
    let mut no_cli = original.clone();
    no_cli.as_object_mut().unwrap().remove("cli");
    assert!(validator.is_valid(&no_cli));
    let decoded: LockDocument = serde_json::from_value(no_cli.clone()).unwrap();
    assert!(decoded.cli.is_none());
    assert_eq!(serde_json::to_value(decoded).unwrap(), no_cli);
}

#[test]
fn typed_cli_pin_serialization_preserves_every_other_lock_pin() {
    // This checks the complete DTO's ability to preserve content. It does not
    // simulate an updater, CAS, policy grant, installer or signature verifier.
    let original = fixture();
    let mut document: LockDocument = serde_json::from_value(original.clone()).unwrap();
    document.cli.as_mut().unwrap().version.0 = "1.2.4".into();
    document.cli.as_mut().unwrap().release_manifest_ref.id.0 = "migra-release-1.2.4".into();
    let serialized = serde_json::to_value(document).unwrap();
    for field in [
        "kind",
        "lock_version",
        "project_id",
        "project_config",
        "document_profiles",
        "compiler",
        "writers",
        "profiles",
        "schemas",
        "operations",
    ] {
        assert_eq!(
            serialized[field], original[field],
            "lost non-CLI pin {field}"
        );
    }
    assert_eq!(serialized["cli"]["platforms"], original["cli"]["platforms"]);
    assert_eq!(
        serialized["cli"]["release_manifest_ref"]["digest"],
        original["cli"]["release_manifest_ref"]["digest"]
    );
    assert!(validator().is_valid(&serialized));
}

#[test]
fn typed_config_or_compiler_pin_serialization_preserves_cli_and_other_closures() {
    let original = fixture();
    let mut document: LockDocument = serde_json::from_value(original.clone()).unwrap();
    document.project_config.normalizer_ref.version = "1.0.1".into();
    let serialized = serde_json::to_value(document).unwrap();
    for field in [
        "cli",
        "compiler",
        "writers",
        "profiles",
        "schemas",
        "operations",
        "document_profiles",
    ] {
        assert_eq!(
            serialized[field], original[field],
            "config projection dropped {field}"
        );
    }
    let mut compiler: LockDocument = serde_json::from_value(original.clone()).unwrap();
    compiler.compiler.version = "1.1.0".into();
    let serialized = serde_json::to_value(compiler).unwrap();
    for field in [
        "cli",
        "project_config",
        "writers",
        "profiles",
        "schemas",
        "operations",
        "document_profiles",
    ] {
        assert_eq!(
            serialized[field], original[field],
            "compiler projection dropped {field}"
        );
    }
}

#[test]
fn locked_schemas_stay_the_ones_published_locks_pin() {
    // Every project lock pins the authored documents, and `lock update` pins
    // the operation and receipt with the SQLite and D1 profiles. A build
    // refuses a lock that pins any other digest. A changed schema therefore
    // blocks existing projects after an update, so it needs a new document
    // revision that keeps reading this one, not a new fixture value.
    let registry = BuiltinRegistry::load(|cause: CodecFailure| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap();
    // v0.1.0 through v0.3.0.
    for (kind, digest) in [
        (
            "migra.project",
            "d45ecff8c783eddb042ae3c07e7a85441826e27b36fd3d6775a3438b680db70f",
        ),
        (
            "migra.change",
            "85a123d80213a918fb8bf645477870f44d62f23250f6381c95890b635a8f5f9c",
        ),
        (
            "migra.fragment",
            "6b70768877a6f4e5bf0227a2905a0a82e0a0830b07d80b0eb2cdc3d9212d0736",
        ),
        (
            "migra.values",
            "7adea476e94286044c30c1008c2c8851017c7d690c48e85ba77919819b835322",
        ),
        (
            "migra.targets",
            "24ac80c07f169d0175e6543d8f02b009aaff9ed507a371f9e5b2b2cd5d04289d",
        ),
        (
            "migra.test_suite",
            "b6b74ad43e69a63e6eb7f34c70f1ccd25c6006327fca202ea04a98571d4ad939",
        ),
        (
            "migra.operation",
            "d578b9ab5438bd346b1f5a2e54a4178d60bd86445e955397a40f2786f600cf1d",
        ),
        (
            "migra.plan_run_receipt",
            "40d40c07b61792d1f86d32c67c47082b82d2959fd351e66cb762ed1fcb115241",
        ),
    ] {
        let reference = registry
            .contract(&ContractId {
                kind: kind.into(),
                revision: 1,
            })
            .unwrap();
        assert_eq!(reference.digest.0, format!("sha256:{digest}"), "{kind}");
    }
    // The payload schema of `sqlite.schema.transactional`, pinned since v0.2.0.
    let payload = canonical_json(
        "migra/schema/1/jcs-rfc8785-v1",
        &serde_json::from_str(include_str!(
            "../schemas/sqlite-transactional-v1.schema.json"
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        payload.digest.0,
        "sha256:95c8dd9aec36e777279c708adcfaeaae6ee2d95bffe18b18f68131941e5d0af0"
    );
}

#[test]
fn lock_pin_shapes_keep_exact_versions_assets_and_versionless_project_interpretation() {
    let original = fixture();
    let validator = validator();
    for pointer in [
        "/compiler/version",
        "/project_config/normalizer_ref/version",
        "/writers/0/component/version",
        "/cli/version",
    ] {
        for moving in ["latest", "^1.0.0", ">=1.0.0", "*"] {
            let mut invalid = original.clone();
            *invalid.pointer_mut(pointer).unwrap() = json!(moving);
            assert!(
                !validator.is_valid(&invalid),
                "moving pin {pointer}={moving}"
            );
        }
    }
    for pointer in [
        "/project_config/schema_ref/digest",
        "/compiler/assets/0/artifact/digest",
        "/profiles/0/descriptor/digest",
        "/profiles/0/runtime_manifest/digest",
        "/schemas/documents/0/artifact/digest",
        "/cli/platforms/0/executable_digest",
    ] {
        let mut invalid = original.clone();
        *invalid.pointer_mut(pointer).unwrap() = json!("not-a-digest");
        assert!(!validator.is_valid(&invalid), "invalid hash {pointer}");
    }
    let mut config_version = original.clone();
    config_version["project_config"]["version"] = json!(1);
    assert!(!validator.is_valid(&config_version));
    let mut project_dsl_version = original.clone();
    project_dsl_version["document_profiles"][0]["dsl_version"] = json!(1);
    assert!(!validator.is_valid(&project_dsl_version));
    let mut unknown_component_pin = original.clone();
    unknown_component_pin["compiler"]["unhandled_security_policy"] = json!("keep-me");
    assert!(!validator.is_valid(&unknown_component_pin));
    assert!(serde_json::from_value::<LockDocument>(unknown_component_pin).is_err());
}
