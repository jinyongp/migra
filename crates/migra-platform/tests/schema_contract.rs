#![cfg(feature = "schema")]
use migra_platform::{NativeFileEvidence, NativePath, RelativePath};
use schemars::{JsonSchema, schema_for};
use serde_json::{Value, json};

fn valid<T: JsonSchema>(value: &Value) -> bool {
    let schema = serde_json::to_value(schema_for!(T)).unwrap();
    jsonschema::validator_for(&schema).unwrap().is_valid(value)
}

#[test]
fn exact_native_units_are_bounded_without_forced_unicode_decoding() {
    assert!(valid::<NativePath>(
        &json!({"encoding":"unix","bytes":[255,128]})
    ));
    assert!(valid::<NativePath>(
        &json!({"encoding":"windows","utf16":[55296]})
    ));
    assert!(!valid::<NativePath>(
        &json!({"encoding":"unix","bytes":[256]})
    ));
    assert!(!valid::<NativePath>(
        &json!({"encoding":"windows","utf16":[65536]})
    ));
    assert!(!valid::<NativePath>(
        &json!({"encoding":"unix","bytes":[1],"utf16":[1]})
    ));
}

#[test]
fn persisted_evidence_needs_fixed_hashes_and_closed_native_identity() {
    let mut value = json!({"profile_id":[1],"object_key":{"kind":"windows","volume_serial":42,"file_id":vec![7;16]},
        "managed_generation":[2],"marker_relative":{"segments":[{"encoding":"windows","utf16":[109]}]},
        "marker_sha256":vec![0;32],"content_sha256":vec![1;32],"byte_length":5});
    assert!(valid::<NativeFileEvidence>(&value));
    value["marker_sha256"] = json!(vec![0; 31]);
    assert!(!valid::<NativeFileEvidence>(&value));
    value["marker_sha256"] = json!(vec![0; 32]);
    value["object_key"]["file_id"] = json!(vec![0; 15]);
    assert!(!valid::<NativeFileEvidence>(&value));
    value["object_key"]["file_id"] = json!(vec![0; 16]);
    value["process_local_handle"] = json!(4);
    assert!(!valid::<NativeFileEvidence>(&value));
}

#[test]
fn relative_native_paths_reject_mixed_encodings_empty_escape_and_separators() {
    for value in [
        json!({"segments":[]}),
        json!({"segments":[{"encoding":"unix","bytes":[]}]}),
        json!({"segments":[{"encoding":"unix","bytes":[46,46]}]}),
        json!({"segments":[{"encoding":"unix","bytes":[97,47,98]}]}),
        json!({"segments":[{"encoding":"windows","utf16":[97,92,98]}]}),
        json!({"segments":[{"encoding":"unix","bytes":[97]},{"encoding":"windows","utf16":[98]}]}),
    ] {
        assert!(!valid::<RelativePath>(&value), "{value}");
    }
    assert!(valid::<RelativePath>(
        &json!({"segments":[{"encoding":"unix","bytes":[255]}]})
    ));
}

#[test]
fn generated_native_schema_files_match_types_and_compile_offline() {
    for (name, current) in [
        (
            "native-file-evidence-v1.schema.json",
            serde_json::to_value(schema_for!(NativeFileEvidence)).unwrap(),
        ),
        (
            "native-path-v1.schema.json",
            serde_json::to_value(schema_for!(NativePath)).unwrap(),
        ),
        (
            "relative-path-v1.schema.json",
            serde_json::to_value(schema_for!(RelativePath)).unwrap(),
        ),
    ] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("schemas")
            .join(name);
        let saved: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(saved, current, "{name}");
        assert!(jsonschema::validator_for(&saved).is_ok());
    }
}
