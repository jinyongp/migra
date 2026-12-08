#![cfg(feature = "schema")]
//! Independent wire consumers. These tests validate carriers and declarations;
//! no database, child process, runner or authorization provider is exercised.
use migra_contracts::execution::*;
use schemars::{JsonSchema, schema_for};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

fn accepts<T: JsonSchema>(instance: &Value) -> bool {
    let schema = serde_json::to_value(schema_for!(T)).unwrap();
    jsonschema::draft202012::options()
        .build(&schema)
        .unwrap()
        .is_valid(instance)
}
fn roundtrip<T: JsonSchema + DeserializeOwned + Serialize>(instance: &Value) {
    assert!(
        accepts::<T>(instance),
        "contract rejected independent fixture: {instance}"
    );
    let decoded: T = serde_json::from_value(instance.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), *instance);
}
fn artifact() -> Value {
    json!({"kind":"migra.fixture", "format_revision":1, "digest":format!("sha256:{}", "a".repeat(64)), "byte_length":"1"})
}
fn digest() -> Value {
    json!(format!("sha256:{}", "b".repeat(64)))
}
fn schema_ref() -> Value {
    json!({"id":"migra.fixture", "revision":1, "digest":digest()})
}
fn profile() -> Value {
    json!({"adapter_id":"adapter:fixture", "descriptor":artifact(), "profile_id":"profile:fixture", "runtime_manifest":artifact()})
}
fn stamp() -> Value {
    json!({"observed_at":"2026-11-03T00:00:00Z", "evidence":[artifact()]})
}
fn target() -> Value {
    json!({"binding":artifact(), "binding_revision":"binding-r1", "identity":{"kind":"storage", "authority":artifact(), "namespace":"preview/한글-A", "revision":"store-r1"}, "resource_name":"顧客/고객", "profile":profile()})
}
fn inspection_target() -> Value {
    json!({"registered_target_id":"target:fixture", "binding":artifact(), "binding_revision":"binding-r1", "profile":profile()})
}
fn attempt() -> Value {
    json!({"run_id":"run:1", "activation_id":"activation:1", "effect_id":"effect:1", "attempt_id":"attempt:1", "session_generation":"session:1"})
}
fn recovery() -> Value {
    json!({"target":target(), "request_id":"request:1", "meaning_digest":digest(), "plan":artifact(), "attempt":attempt()})
}
fn diagnostic() -> Value {
    json!({"code":"migra.execution.outcome_unknown", "severity":"error", "message":"The effect outcome is unknown.", "parameters":{}, "path":{"kind":"none"}, "related":[], "redacted_details":{}, "scope":{"kind":"run", "run_id":"run:1", "effect_id":"effect:1"}, "retry":"reconcile_first", "error":{"category":"unknown", "phase":"observation"}})
}
fn operation() -> Value {
    json!({"operation":{"type":"postgres.schema.create", "version":1, "schema":schema_ref(), "resource":"顧客/고객", "payload":{"schema":schema_ref(), "template":artifact(), "bindings":{}}, "effects":[], "transaction":"required", "completion":"effect_receipt", "recovery":{"kind":"transaction_receipt", "receipt_schema":schema_ref()}, "required_capabilities":[]}, "operation_digest":digest(), "descriptor":artifact(), "profile":profile(), "validation_evidence":artifact()})
}
fn dispatch_report() -> Value {
    json!({"attempt":attempt(), "unit_digest":digest(), "stage":"dispatched", "effect":{"kind":"committed", "receipt":artifact()}, "changes":"complete", "output":{"kind":"unavailable", "diagnostics":[diagnostic()]}, "guard":{"kind":"held", "session_generation":"session:1", "evidence":[artifact()]}, "continuation":"recover_output", "authority_revision":"authority-r2", "effect_revision":"effect-r2", "stamp":stamp(), "diagnostics":[], "recovery":recovery()})
}
fn initialize_request() -> Value {
    json!({"jsonrpc":"2.0", "id":"rpc:initialize:1", "method":"migra.initialize", "params":{"protocol_major":1, "protocol_minor":0, "role":"writer", "descriptor":artifact(), "profile":profile(), "request_context":"correlation:1"}})
}

#[test]
fn rpc_method_and_named_params_form_one_strict_contract() {
    let request = initialize_request();
    roundtrip::<AdapterRpcRequest>(&request);
    for value in [json!(null), json!(1), json!([]), json!({})] {
        let mut invalid = request.clone();
        invalid["id"] = value;
        assert!(!accepts::<AdapterRpcRequest>(&invalid));
    }
    for method in [
        "migra.open_guarded",
        "migra.admit",
        "migra.initialize_authority",
        "core.resolve_secret",
        "migra.unknown",
    ] {
        let mut invalid = request.clone();
        invalid["method"] = json!(method);
        assert!(
            !accepts::<AdapterRpcRequest>(&invalid),
            "unexpected executable method {method}"
        );
    }
    let mut invalid = request.clone();
    invalid["params"] = json!([request["params"].clone()]);
    assert!(!accepts::<AdapterRpcRequest>(&invalid));
    let mut mismatch = request.clone();
    mismatch["method"] = json!("migra.cancel");
    assert!(!accepts::<AdapterRpcRequest>(&mismatch));
    let mut version = request;
    version["jsonrpc"] = json!("1.0");
    assert!(!accepts::<AdapterRpcRequest>(&version));
}

#[test]
fn rpc_transport_id_and_durable_ids_are_separate_required_fields() {
    let request = json!({"jsonrpc":"2.0", "id":"rpc:9", "method":"migra.cancel", "params":{"attempt":attempt(), "request_id":"request:cancel:1", "meaning_digest":digest(), "expected_authority_revision":"authority-r1", "expected_effect_revision":"effect-r1"}});
    roundtrip::<AdapterRpcRequest>(&request);
    for path in [
        "request_id",
        "meaning_digest",
        "attempt",
        "expected_effect_revision",
    ] {
        let mut missing = request.clone();
        missing["params"].as_object_mut().unwrap().remove(path);
        assert!(
            !accepts::<AdapterRpcRequest>(&missing),
            "missing durable field {path}"
        );
    }
    let mut numeric = request;
    numeric["params"]["request_id"] = json!(9);
    assert!(!accepts::<AdapterRpcRequest>(&numeric));
}

#[test]
fn rpc_responses_cannot_mix_success_error_or_leak_handle_fields() {
    let response = json!({"jsonrpc":"2.0", "id":"rpc:1", "result":{"outcome":{"kind":"rejected", "error":{"code":"unsupported", "diagnostics":[diagnostic()], "retry":"after_input", "phase":"before_dispatch"}}}});
    roundtrip::<AdapterRpcSuccess<CancelResult>>(&response);
    let mut mixed = response.clone();
    mixed["error"] = json!({"code":-32603,"message":"internal"});
    assert!(!accepts::<AdapterRpcSuccess<CancelResult>>(&mixed));
    for field in [
        "auth",
        "identity_handle",
        "secret_lease",
        "credential",
        "os_handle",
    ] {
        let mut leaked = initialize_request();
        leaked["params"][field] = json!("must-not-cross-boundary");
        assert!(
            !accepts::<AdapterRpcRequest>(&leaked),
            "handle field {field} accepted"
        );
    }
    let error = json!({"jsonrpc":"2.0", "id":null, "error":{"code":-32700,"message":"Invalid JSON input."}});
    roundtrip::<AdapterRpcError>(&error);
    let mut missing = error;
    missing.as_object_mut().unwrap().remove("id");
    assert!(!accepts::<AdapterRpcError>(&missing));
}

#[test]
fn optional_values_are_omitted_and_never_replaced_with_null() {
    let value = inspection_target();
    roundtrip::<InspectionTarget>(&value);
    for key in ["expected_identity", "requested_scope"] {
        let mut invalid = value.clone();
        invalid[key] = Value::Null;
        assert!(!accepts::<InspectionTarget>(&invalid));
    }
    let unknown_incarnation = json!({"kind":"database", "physical_target_id":"database:1", "authority_presence":"unknown"});
    roundtrip::<ObservedTargetIdentity>(&unknown_incarnation);
    let mut null_incarnation = unknown_incarnation;
    null_incarnation["target_incarnation"] = Value::Null;
    assert!(!accepts::<ObservedTargetIdentity>(&null_incarnation));
    let running = json!({"kind":"running"});
    roundtrip::<EffectOutcome>(&running);
    let mut null_job = running;
    null_job["job"] = Value::Null;
    assert!(!accepts::<EffectOutcome>(&null_job));
}

#[test]
fn unknown_and_absence_are_distinct_serialized_authority_observations() {
    for observation in [
        json!({"kind":"authority_missing", "stamp":stamp()}),
        json!({"kind":"indeterminate", "stamp":stamp(), "diagnostics":[diagnostic()]}),
        json!({"kind":"outside_retention", "stamp":stamp(), "recovery":{"kind":"execution", "key":recovery()}}),
        json!({"kind":"absent", "revision":"authority-r1", "lookup":{"kind":"request", "request_id":"request:1", "meaning_digest":digest()}, "stamp":stamp(), "absence_scope":"current_retained_index"}),
    ] {
        roundtrip::<AuthorityObservation>(&observation);
    }
    let invalid = json!({"kind":"absent", "stamp":stamp()});
    assert!(!accepts::<AuthorityObservation>(&invalid));
    let unknown = json!({"kind":"unknown", "stamp":stamp(), "diagnostics":[diagnostic()]});
    roundtrip::<IdentityObservation>(&unknown);
    assert!(!accepts::<IdentityObservation>(&Value::Null));
}

#[test]
fn bootstrap_metadata_is_explicit_versioned_and_graph_optional() {
    let manifest = json!({"kind":"migra.authority_bootstrap", "bootstrap_version":1, "authority_namespace":"migra", "authority_format":schema_ref(), "intended_incarnation":"incarnation:planned", "context":{"project_id":"project:1", "scope_id":"scope:1"}, "management_scope":artifact(), "metadata_only":true});
    roundtrip::<AuthorityBootstrapManifest>(&manifest);
    for (key, invalid_value) in [
        ("metadata_only", json!(false)),
        ("bootstrap_version", json!(2)),
        ("kind", json!("migra.plan")),
    ] {
        let mut invalid = manifest.clone();
        invalid[key] = invalid_value;
        assert!(!accepts::<AuthorityBootstrapManifest>(&invalid));
    }
    let mut arbitrary = manifest.clone();
    arbitrary["operations"] = json!([{"sql":"DROP TABLE customers"}]);
    assert!(!accepts::<AuthorityBootstrapManifest>(&arbitrary));
    // Version 2 fixes an adoption premise; version 1 never carries one.
    let premise = json!({"evidence":artifact(), "schema":artifact(), "ledgers":[]});
    let mut adoption = manifest.clone();
    adoption["bootstrap_version"] = json!(2);
    adoption["adoption"] = premise.clone();
    roundtrip::<AuthorityBootstrapManifest>(&adoption);
    let mut legacy_with_premise = manifest.clone();
    legacy_with_premise["adoption"] = premise;
    assert!(!accepts::<AuthorityBootstrapManifest>(&legacy_with_premise));
    let mut null_graph = manifest;
    null_graph["context"]["graph_id"] = Value::Null;
    assert!(!accepts::<AuthorityBootstrapManifest>(&null_graph));
}

#[test]
fn committed_effect_with_unavailable_output_is_preserved_exactly() {
    let report = dispatch_report();
    roundtrip::<DispatchReport>(&report);
    let decoded: DispatchReport = serde_json::from_value(report).unwrap();
    assert!(matches!(decoded.effect, EffectOutcome::Committed { .. }));
    assert!(matches!(decoded.output, OutputState::Unavailable { .. }));
    assert_eq!(decoded.continuation, Continuation::RecoverOutput);
    let mut missing = dispatch_report();
    missing.as_object_mut().unwrap().remove("recovery");
    assert!(!accepts::<DispatchReport>(&missing));
    let mut raw_error = dispatch_report();
    raw_error["driver_error"] = json!("postgres://credential@host/private");
    assert!(!accepts::<DispatchReport>(&raw_error));
}

#[test]
fn report_schema_rejects_contradictory_dispatch_completion_and_recovery() {
    let mut valid = dispatch_report();
    valid["stage"] = json!("not_dispatched");
    valid["effect"] = json!({"kind":"not_started", "evidence":[artifact()]});
    valid["changes"] = json!("none");
    valid["output"] = json!({"kind":"not_required"});
    valid["continuation"] = json!("no_further_dispatch");
    let mut rejected = diagnostic();
    rejected["code"] = json!("migra.adapter.unsupported_profile");
    rejected["message"] = json!("The required execution profile is unsupported.");
    rejected["error"] = json!({"category":"unsupported", "phase":"before_dispatch"});
    rejected["retry"] = json!("after_input");
    valid["diagnostics"] = json!([rejected]);
    roundtrip::<DispatchReport>(&valid);
    for (field, value) in [
        ("effect", json!({"kind":"committed","receipt":artifact()})),
        ("output", json!({"kind":"unknown","evidence":[]})),
        ("changes", json!("complete")),
        ("diagnostics", json!([])),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = value;
        assert!(!accepts::<DispatchReport>(&invalid));
    }
    let mut uncertain = dispatch_report();
    uncertain["stage"] = json!("unknown");
    assert!(!accepts::<DispatchReport>(&uncertain));
    uncertain["effect"] = json!({"kind":"unknown", "evidence":[artifact()]});
    roundtrip::<DispatchReport>(&uncertain);
    for continuation in ["observe_original", "explicit_resume", "stop_confirmed"] {
        let mut forbidden = dispatch_report();
        forbidden["continuation"] = json!(continuation);
        assert!(!accepts::<DispatchReport>(&forbidden));
    }
}

#[test]
fn execution_units_require_schema_bound_operations_and_nonempty_atomic_members() {
    let single = json!({"kind":"single","operation":operation()});
    roundtrip::<ExecutionUnit>(&single);
    let atomic = json!({"kind":"atomic_group","resource_name":"顧客/고객","members":[{"kind":"invoke","operation":operation()}]});
    roundtrip::<ExecutionUnit>(&atomic);
    let mut empty = atomic;
    empty["members"] = json!([]);
    assert!(!accepts::<ExecutionUnit>(&empty));
    let mut raw = single.clone();
    raw["operation"]["operation"]["payload"] = json!({"sql":"DROP TABLE customers"});
    assert!(!accepts::<ExecutionUnit>(&raw));
    let mut missing = single;
    missing["operation"]
        .as_object_mut()
        .unwrap()
        .remove("validation_evidence");
    assert!(!accepts::<ExecutionUnit>(&missing));
}

#[test]
fn wide_history_sequences_remain_exact_decimal_strings() {
    let item = json!({"kind":"history_event","sequence":"9007199254740993","schema":schema_ref(),"payload":{"digest":digest(),"byte_length":"18446744073709551615"}});
    roundtrip::<AuthorityItem>(&item);
    for number in [
        json!(9007199254740993_u64),
        json!("18446744073709551616"),
        json!("01"),
        json!("-1"),
    ] {
        let mut invalid = item.clone();
        invalid["sequence"] = number;
        assert!(!accepts::<AuthorityItem>(&invalid));
    }
}

#[test]
fn coverage_duplicates_are_rejected_without_claiming_complete_observation() {
    let partial = json!({"requested":["identity","scope"],"checked":["identity"],"excluded":[],"unsupported":[]});
    roundtrip::<Coverage>(&partial);
    let mut duplicate = partial;
    duplicate["checked"] = json!(["identity", "identity"]);
    assert!(!accepts::<Coverage>(&duplicate));
    // Subset and cross-array disjointness are semantic requirements. The
    // test-only safety model checks those beyond JSON Schema's local scope.
}

#[test]
fn close_and_cancel_ack_remain_cleanup_and_delivery_metadata() {
    let close = json!({"session_generation":"session:1","session":"unknown","guard_release":"unknown","stamp":stamp(),"diagnostics":[]});
    roundtrip::<CloseReport>(&close);
    let cancel = json!({"kind":"recorded","request_id":"request:cancel:1","revision":"control-r1","receipt":artifact(),"delivery":"acknowledged","subsequent_dispatch":"blocked","stamp":stamp()});
    roundtrip::<CancelOutcome>(&cancel);
    let mut forged = cancel;
    forged["effect"] = json!({"kind":"rolled_back","receipt":artifact()});
    assert!(!accepts::<CancelOutcome>(&forged));
}

#[test]
fn planned_stdio_has_no_guarded_execution_claim_or_unbounded_framing() {
    let policy = std::hint::black_box(STDIO_FRAMING_POLICY);
    assert_eq!(
        STDIO_METHODS,
        [
            "migra.initialize",
            "migra.compile",
            "migra.inspect",
            "migra.invoke",
            "migra.observe",
            "migra.cancel"
        ]
    );
    assert_eq!(policy.max_frame_bytes, 1_048_576);
    assert_eq!(policy.max_json_depth, 64);
    assert!(policy.accept_input_crlf);
    assert!(
        policy.reject_bom
            && policy.reject_blank_lines
            && policy.reject_duplicate_keys
            && policy.reject_batch
    );
    assert!(
        policy.reject_raw_stdout_logs
            && policy.named_object_params_only
            && policy.string_request_id_only
    );
    let supported = std::hint::black_box(STDIO_GUARDED_EXECUTION_SUPPORTED);
    assert!(!supported);
}

#[test]
fn stdio_initialize_binds_the_response_to_the_fixed_request_and_descriptor() {
    use stdio::{FrameViolation, decode_initialize_response};
    let request: InitializeRpcRequest = serde_json::from_value(initialize_request()).unwrap();
    let key = json!({"namespace":"fixture.adapter","name":"observe","semantic_revision":1});
    let allowed = [serde_json::from_value(key.clone()).unwrap()];
    let response = json!({
        "jsonrpc":"2.0", "id":"rpc:initialize:1", "result":{
            "protocol_major":1, "protocol_minor":0, "descriptor":artifact(), "profile":profile(),
            "supported_operations":[key.clone()], "evidence":[]
        }
    });
    let admit = |response: Value| {
        let frame = format!("{response}\n");
        decode_initialize_response(frame.as_bytes(), &request, &allowed)
    };
    assert_eq!(
        admit(response.clone()).unwrap().supported_operations,
        allowed
    );
    let mut mismatch = response.clone();
    mismatch["id"] = json!("rpc:another:1");
    assert_eq!(admit(mismatch), Err(FrameViolation::IdentityMismatch));
    let mut mismatch = response.clone();
    mismatch["result"]["protocol_minor"] = json!(1);
    assert_eq!(admit(mismatch), Err(FrameViolation::IdentityMismatch));
    let mut mismatch = response.clone();
    mismatch["result"]["profile"]["profile_id"] = json!("profile:substituted");
    assert_eq!(admit(mismatch), Err(FrameViolation::IdentityMismatch));
    let mut mismatch = response.clone();
    mismatch["result"]["supported_operations"] = json!([key.clone(), key]);
    assert_eq!(admit(mismatch), Err(FrameViolation::CapabilityMismatch));
    let mut mismatch = response;
    mismatch["result"]["supported_operations"][0]["name"] = json!("unknown");
    assert_eq!(admit(mismatch), Err(FrameViolation::CapabilityMismatch));
}

#[test]
fn registered_keys_are_constrained_without_restricting_user_resource_names() {
    let capability = json!({"name":"transaction.atomic-group", "declared":false, "conformance":{"kind":"not_run"}});
    roundtrip::<CapabilityDeclaration>(&capability);
    for invalid_name in ["", "UpperCase", "unknown capability", "../path", "환경"] {
        let mut invalid = capability.clone();
        invalid["name"] = json!(invalid_name);
        assert!(!accepts::<CapabilityDeclaration>(&invalid));
    }
    // User-facing names retain arbitrary Unicode, case and slash semantics.
    roundtrip::<TargetBinding>(&target());
    let key = json!({"namespace":"postgres", "name":"schema.create", "semantic_revision":1});
    roundtrip::<OperationKey>(&key);
    let mut invalid = key;
    invalid["semantic_revision"] = json!(0);
    assert!(!accepts::<OperationKey>(&invalid));
}

#[test]
fn authorization_action_sets_are_nonempty_unique_and_explicit() {
    let permit = json!({"kind":"permit", "scope":{"kind":"project", "project_id":"project:1"}, "actions":[{"kind":"read"}]});
    roundtrip::<AuthorizationVerdict>(&permit);
    let mut empty = permit.clone();
    empty["actions"] = json!([]);
    assert!(!accepts::<AuthorizationVerdict>(&empty));
    let mut duplicate = permit;
    duplicate["actions"] = json!([{"kind":"read"},{"kind":"read"}]);
    assert!(!accepts::<AuthorizationVerdict>(&duplicate));
    let unknown = json!({"kind":"unknown", "diagnostics":[diagnostic()]});
    roundtrip::<AuthorizationVerdict>(&unknown);
    let mut implicit = unknown;
    implicit["permit"] = json!(true);
    assert!(!accepts::<AuthorizationVerdict>(&implicit));
}

#[test]
fn exact_semantic_versions_and_environment_values_have_explicit_bounds() {
    let semantic =
        json!({"kind":"semantic", "slot":"dataset/token", "provider_version":"version:2026-11-03"});
    roundtrip::<SecretPurpose>(&semantic);
    for version in ["", "latest", "v1\u{0000}secret", "v1\nsecret"] {
        let mut invalid = semantic.clone();
        invalid["provider_version"] = json!(version);
        assert!(!accepts::<SecretPurpose>(&invalid));
    }
    let program = json!({"executable":artifact(), "runtime":artifact(), "arguments":["--input","snapshot"], "cwd_snapshot":artifact(), "environment_names":["LANG","TZ"], "public_environment":{"LANG":"C.UTF-8","TZ":"UTC"}, "policy":artifact()});
    roundtrip::<TrustedProgram>(&program);
    for name in ["", "A=B", "A\u{0000}B"] {
        let mut invalid = program.clone();
        invalid["public_environment"] = json!({(name):"value"});
        assert!(!accepts::<TrustedProgram>(&invalid));
    }
    let mut nul_value = program.clone();
    nul_value["public_environment"]["LANG"] = json!("C\u{0000}private");
    assert!(!accepts::<TrustedProgram>(&nul_value));
    let mut duplicate = program;
    duplicate["environment_names"] = json!(["LANG", "LANG"]);
    assert!(!accepts::<TrustedProgram>(&duplicate));
    let minor = json!(9_007_199_254_740_991_u64);
    roundtrip::<ProtocolMinor>(&minor);
    assert!(!accepts::<ProtocolMinor>(&json!(9_007_199_254_740_992_u64)));
}
