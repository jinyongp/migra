//! Runtime codecs stay offline; schema generation remains optional.

#[path = "support/catalog.rs"]
mod catalog_support;

use serde_json::json;
use std::{fs, path::Path};

#[test]
fn runtime_dependencies_preserve_codec_ownership_and_offline_resolution() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let workspace =
        catalog_support::toml_value(&fs::read_to_string(root.join("Cargo.toml")).unwrap()).unwrap();
    assert_eq!(workspace["workspace"]["resolver"], "3");
    for name in ["migra-contracts", "migra-platform"] {
        let package_root = root.join("crates").join(name);
        let package = catalog_support::toml_value(
            &fs::read_to_string(package_root.join("Cargo.toml")).unwrap(),
        )
        .unwrap();
        let dependencies = package["dependencies"].as_object().unwrap();
        let expected = if name == "migra-contracts" {
            vec![
                "jsonschema",
                "migra-core",
                "schemars",
                "serde",
                "serde_json",
                "serde_json_canonicalizer",
                "sha2",
            ]
        } else {
            vec!["schemars", "serde", "sha2"]
        };
        assert_eq!(
            dependencies.keys().map(String::as_str).collect::<Vec<_>>(),
            expected,
            "{name} reviewed runtime dependencies"
        );
        assert_eq!(
            package["features"],
            json!({"default": [], "schema": ["dep:schemars"]})
        );
        assert_eq!(dependencies["schemars"]["optional"], true);
        assert_eq!(dependencies["schemars"]["workspace"], true);
        assert_eq!(dependencies["serde"]["workspace"], true);
        assert!(
            package.get("bin").is_none(),
            "this scope provides no product executable"
        );
        assert!(!package_root.join("src/main.rs").exists());
        assert!(!package_root.join("src/bin").exists());
        assert_eq!(
            package["example"][0]["required-features"],
            json!(["schema"])
        );
        for dependency in ["jsonschema", "serde_json"] {
            if name == "migra-contracts" {
                assert_eq!(dependencies[dependency]["workspace"], true);
            } else {
                assert!(package["dev-dependencies"].get(dependency).is_some());
                assert!(!dependencies.contains_key(dependency));
            }
        }
    }
    assert_eq!(
        workspace["workspace"]["dependencies"]["jsonschema"]["default-features"],
        false
    );
    let validator = &workspace["workspace"]["dependencies"]["jsonschema"];
    assert!(
        validator
            .get("features")
            .is_none_or(|features| features.as_array().unwrap().is_empty()),
        "file/HTTP resolution must not be enabled for the contract validator"
    );
}
