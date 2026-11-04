use super::*;
use crate::{OpaqueId, cli::*, storage::*};

fn registry() -> BuiltinRegistry<impl Fn(CodecFailure) -> CodecError> {
    BuiltinRegistry::load(|cause| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap()
}
fn limits() -> CodecLimits {
    CodecLimits {
        max_bytes: UInt64Decimal("1048576".into()),
        max_depth: 64,
        max_items: UInt64Decimal("65536".into()),
    }
}
fn record() -> EnvironmentRecord {
    EnvironmentRecord {
        kind: EnvironmentRecordKind::EnvironmentRecord,
        format_revision: FormatRevisionOne(1),
        id: OpaqueId("env-original".into()),
        state: EnvironmentState::Active {
            name: "租户/Preview e\u{301}".into(),
            binding_ids: vec![OpaqueId("binding-original".into())],
        },
    }
}
#[test]
fn exact_canonical_bytes_identity_and_fixed_schema_remain_bound_to_the_original_record() {
    let registry = registry();
    let codec = EnvironmentRecordCodec::new(&registry);
    let frozen = codec.environment(&record(), limits()).unwrap();
    assert_eq!(
        frozen.key(),
        &ProjectRecordKey::Environment {
            id: OpaqueId("env-original".into())
        }
    );
    assert_eq!(frozen.schema().id, "migra.environment_record");
    assert_eq!(
        frozen.artifact().byte_length.0,
        frozen.bytes().len().to_string()
    );
    let value = codec::parse_json(frozen.bytes(), &limits()).unwrap();
    assert_eq!(value["state"]["name"], "租户/Preview e\u{301}");
    let expected =
        codec::canonical_json("migra/environment_record/1/jcs-rfc8785-v1", &value).unwrap();
    assert_eq!(expected.bytes, frozen.bytes());
    assert_eq!(expected.digest, frozen.artifact().digest);
    let index = EnvironmentNameIndexRecord {
        kind: EnvironmentNameKind::EnvironmentName,
        format_version: 1,
        name: "../arbitrary:name".into(),
        environment_id: OpaqueId("env-original".into()),
        state: UniqueIndexState::Released {
            operation_id: OpaqueId("op-original".into()),
        },
    };
    let frozen = codec.name(&index, limits()).unwrap();
    assert_eq!(
        frozen.key(),
        &ProjectRecordKey::EnvironmentName { name: index.name }
    );
    assert_eq!(frozen.schema().id, "migra.environment_name");
    assert_eq!(frozen.artifact().kind, "migra.environment_name");
}
#[test]
fn schema_rejects_duplicate_binding_identity_and_unsupported_record_revision() {
    let registry = registry();
    let codec = EnvironmentRecordCodec::new(&registry);
    let mut original = record();
    if let EnvironmentState::Active { binding_ids, .. } = &mut original.state {
        binding_ids.push(binding_ids[0].clone());
    }
    assert!(codec.environment(&original, limits()).is_err());
    original = record();
    original.format_revision.0 = 2;
    assert!(codec.environment(&original, limits()).is_err());
}
#[test]
fn bytes_nodes_and_depth_are_bounded_before_fixed_schema_admission() {
    let registry = registry();
    let codec = EnvironmentRecordCodec::new(&registry);
    for limit in [
        CodecLimits {
            max_bytes: UInt64Decimal("16".into()),
            ..limits()
        },
        CodecLimits {
            max_items: UInt64Decimal("2".into()),
            ..limits()
        },
        CodecLimits {
            max_depth: 1,
            ..limits()
        },
        CodecLimits {
            max_bytes: UInt64Decimal("1048577".into()),
            ..limits()
        },
    ] {
        assert_eq!(
            codec.environment(&record(), limit).err().unwrap().code,
            CodecErrorCode::ResourceLimit
        );
    }
}
