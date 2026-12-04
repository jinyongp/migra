use migra_contracts::installer::*;
use schemars::JsonSchema;
use serde_json::{Value, json};

fn conforms<T: JsonSchema>(value: &Value) -> bool {
    jsonschema::validator_for(&schemars::schema_for!(T).to_value())
        .unwrap()
        .is_valid(value)
}

#[test]
fn independent_requests_preserve_command_body_binding_and_defaults() {
    for request in [
        json!({"api_version":1,"command":["install"],"request_id":"request_1","body":{"source":{"type":"version","version":"1.2.3"}}}),
        json!({"api_version":1,"command":["install"],"body":{"source":{"type":"bundle","bundle":"./bundle"},"activate":true,"expected_selection_revision":"selection_2"}}),
        json!({"api_version":1,"command":["install"],"body":{"source":{"type":"bundle","bundle":"./bundle","bootstrap_trust_sha256":format!("sha256:{}", "1".repeat(64))}}}),
        json!({"api_version":1,"command":["list"],"body":{}}),
        json!({"api_version":1,"command":["activate"],"body":{"installation_id":"installation_1","if_revision":"selection_2"}}),
    ] {
        assert!(conforms::<InstallerRequest>(&request), "{request}");
        let _: InstallerRequest = serde_json::from_value(request).unwrap();
    }
    let input: InstallInput =
        serde_json::from_value(json!({"source":{"type":"version","version":"1.2.3"}})).unwrap();
    assert!(!input.activate);
}

#[test]
fn rejects_ambiguous_sources_missing_cas_unknown_urls_and_target_overrides() {
    let base = json!({"api_version":1,"command":["install"],"body":{"source":{"type":"version","version":"1.2.3"}}});
    for body in [
        json!({}),
        json!({"source":{"type":"version","version":"latest"}}),
        json!({"source":{"type":"version","version":"1.2.3","bundle":"./b"}}),
        json!({"source":{"type":"url","url":"https://example.invalid/b"}}),
        json!({"source":{"type":"version","version":"1.2.3"},"expected_selection_revision":"selection_2"}),
        json!({"source":{"type":"version","version":"1.2.3"},"activate":false,"expected_selection_revision":"selection_2"}),
        json!({"source":{"type":"version","version":"1.2.3"},"target":"aarch64-apple-darwin"}),
        json!({"source":{"type":"version","version":"1.2.3"},"trust_roots":[]}),
        json!({"source":{"type":"version","version":"1.2.3","bootstrap_trust_sha256":format!("sha256:{}", "1".repeat(64))}}),
        json!({"source":{"type":"bundle","bundle":"./bundle","bootstrap_trust_sha256":"unsigned"}}),
        json!({"source":{"type":"bundle","bundle":"./bundle","bootstrap_trust_sha256":null}}),
    ] {
        let mut request = base.clone();
        request["body"] = body;
        assert!(!conforms::<InstallerRequest>(&request), "{request}");
    }
    for request in [
        json!({"api_version":1,"command":["activate"],"body":{"installation_id":"installation_1"}}),
        json!({"api_version":1,"command":["list"],"body":{"source":{"type":"version","version":"1.2.3"}}}),
        json!({"api_version":1,"command":["install"],"body":{"installation_id":"installation_1","if_revision":"selection_2"}}),
        json!({"api_version":1,"command":["reconcile"],"body":{}}),
        json!({"api_version":1,"command":[],"body":{}}),
    ] {
        assert!(!conforms::<InstallerRequest>(&request), "{request}");
    }
}

fn unknown_install() -> Value {
    json!({"installation_id":null,"version":null,"target":null,"digest":null,"archive_digest":null,"executable_digest":null,"executable_path":null,"release_manifest_ref":null,"release_manifest_path":null,"installation_status":"unknown","activation_status":"unknown","selection_revision":null,"previous_selection":null,"replayed":false,"staging_evidence":[],"recovery":{"request_id":"request_1","operation_id":"operation_1","evidence_refs":[],"reconcile_key":"install_request_1"}})
}

#[test]
fn output_fields_are_required_nullable_without_fabricated_success_values() {
    let data = unknown_install();
    assert!(conforms::<InstallData>(&data));
    for field in [
        "installation_id",
        "digest",
        "executable_path",
        "release_manifest_ref",
        "previous_selection",
        "recovery",
    ] {
        let mut bad = data.clone();
        bad.as_object_mut().unwrap().remove(field);
        assert!(!conforms::<InstallData>(&bad), "{field}");
    }
    let mut bad = data;
    bad["download_url"] = json!("https://example.invalid/b");
    assert!(!conforms::<InstallData>(&bad));
}

#[test]
fn output_rejects_installed_without_identity_or_activated_without_selection() {
    let base = unknown_install();
    let mut bad = base.clone();
    bad["installation_status"] = json!("installed");
    assert!(!conforms::<InstallData>(&bad));
    let mut bad = base.clone();
    bad["activation_status"] = json!("activated");
    assert!(!conforms::<InstallData>(&bad));
    let mut bad = base;
    bad["recovery"] = Value::Null;
    assert!(!conforms::<InstallData>(&bad));
    let bad = json!({"installation_id":"installation_1","activation_status":"not_requested","selection":null,"previous_selection":null,"recovery":null});
    assert!(!conforms::<ActivateData>(&bad));
}

#[test]
fn installer_envelope_reuses_carrier_but_rejects_cross_command_data() {
    let envelope = json!({"api_version":1,"command":["install"],"invocation_id":"invocation_1","request_id":"request_1","outcome":"succeeded","effect_status":"complete","condition_status":"not_checked","data":{"installations":[],"selection":null,"retention":[],"observed_at":"2026-11-03T00:00:00Z","catalog_revision":"catalog_1","scope":{"catalog_id":"catalog_1","host_id":"host_1","root":"/tmp/synthetic","unknown_external_roots":true}},"diagnostics":[],"next_actions":[]});
    assert!(!conforms::<InstallerEnvelope>(&envelope));
    let mut list = envelope;
    list["command"] = json!(["list"]);
    list["effect_status"] = json!("none");
    assert!(conforms::<InstallerEnvelope>(&list));
    let decoded: InstallerEnvelope = serde_json::from_value(list).unwrap();
    assert!(
        serde_json::to_value(decoded)
            .unwrap()
            .get("invocation_id")
            .is_some()
    );
}

#[test]
fn installer_dependency_boundary_has_no_app_store_adapter_or_authoring() {
    let manifest = include_str!("../Cargo.toml");
    for forbidden in [
        "migra-app",
        "migra-store",
        "migra-adapter-pg",
        "migra-authoring",
    ] {
        assert!(!manifest.contains(forbidden), "{forbidden}");
    }
    assert!(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/main.rs")
            .is_file()
    );
}
