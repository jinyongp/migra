#![cfg(feature = "schema")]

use serde_json::{Value, json};
use std::{fs, path::Path};

// The bundled schemas must be usable without resolving files or network URLs.
// `$schema` names the dialect; it is not an instruction to retrieve a document.
fn local_references(value: &Value) -> bool {
    match value {
        Value::Object(object) => object.iter().all(|(key, item)| {
            if matches!(key.as_str(), "$ref" | "$dynamicRef" | "$recursiveRef") {
                item.as_str()
                    .is_some_and(|reference| reference.starts_with('#'))
            } else {
                local_references(item)
            }
        }),
        Value::Array(items) => items.iter().all(local_references),
        _ => true,
    }
}

#[test]
fn every_bundled_schema_is_valid_and_self_contained() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas");
    let mut count = 0;
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
            continue;
        }
        let schema: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        jsonschema::draft202012::meta::validate(&schema)
            .unwrap_or_else(|error| panic!("invalid schema {}: {error}", path.display()));
        assert!(
            local_references(&schema),
            "external schema reference: {}",
            path.display()
        );
        jsonschema::draft202012::options().build(&schema).unwrap();
        count += 1;
    }
    assert!(count > 0, "the checked-in schema bundle is missing");
}

#[test]
fn external_and_dangling_references_are_rejected_offline() {
    for reference in [
        "https://example.invalid/schema",
        "file:///tmp/migra-private.json",
    ] {
        let schema = json!({"$ref": reference});
        assert!(!local_references(&schema));
        assert!(jsonschema::draft202012::options().build(&schema).is_err());
    }
    let dangling = json!({"$ref": "#/$defs/absent"});
    assert!(jsonschema::draft202012::options().build(&dangling).is_err());
    assert!(!local_references(
        &json!({"$defs":{"nested":{"$dynamicRef":"https://example.invalid/hidden"}}})
    ));
}
