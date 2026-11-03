//! Independent wire expectations, not evidence of a compiler, reducer, or DB provider.
#![cfg(feature = "schema")]

use migra_contracts::domain::*;
use schemars::{JsonSchema, schema_for};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

fn accepts<T: JsonSchema>(value: &Value) -> bool {
    let schema = serde_json::to_value(schema_for!(T)).unwrap();
    jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&schema)
        .unwrap()
        .is_valid(value)
}

fn valid<T: JsonSchema + DeserializeOwned + Serialize>(value: Value) {
    assert!(accepts::<T>(&value), "invalid independent fixture {value}");
    let decoded: T = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), value);
}

fn artifact() -> Value {
    json!({"kind":"migra.test_asset","format_revision":1,
        "digest":format!("sha256:{}", "0".repeat(64)),"byte_length":"1"})
}

fn schema_ref() -> Value {
    json!({"id":"migra.test","revision":1,"digest":format!("sha256:{}", "1".repeat(64))})
}

fn profile() -> Value {
    json!({"adapter_id":"adapter_1","descriptor":artifact(),
        "profile_id":"profile_1","runtime_manifest":artifact()})
}

fn selector() -> Value {
    json!({"type":"postgres.object","version":1,"schema":schema_ref(),"value":artifact()})
}

fn coverage() -> Value {
    json!({"selection":selector(),"mode":"whole_object","required_facets":[]})
}

fn payload() -> Value {
    json!({"schema":schema_ref(),"template":artifact(),"bindings":{}})
}

fn operation() -> Value {
    json!({"type":"postgres.table.create","version":1,"schema":schema_ref(),
        "resource":"db","payload":payload(),"effects":[],"transaction":"required",
        "completion":"effect_receipt","recovery":{"kind":"transaction_receipt","receipt_schema":schema_ref()},
        "required_capabilities":["transaction_receipt"]})
}

fn invoke(id: &str) -> Value {
    json!({"kind":"invoke","header":{"id":id,"needs":[]},"operation":operation()})
}

fn atomic() -> Value {
    json!({"kind":"atomic","header":{"id":"tx","needs":[]},"resource":"db",
        "bindings":{},"steps":[invoke("create")],"outputs":{}})
}

fn batch() -> Value {
    json!({"kind":"batch","header":{"id":"backfill","needs":[]},"bindings":{},
        "item_input":"item","iterator":payload(),
        "identity":{"stable_key":"/id","key_type":{"schema":schema_ref(),"pointer":""},
            "source_version":{"kind":"input","name":"source_version"},"source_set_policy":payload()},
        "body":[atomic()],"checkpoint":{"codec":schema_ref(),"effect_atomicity":"same_commit",
            "recovery":{"kind":"transaction_receipt","receipt_schema":schema_ref()}},
        "termination":{"predicate":payload(),"required_coverage":coverage()},
        "budget":{"batch_size":"100","concurrency":"2","execution":{"limits":{}}}})
}

fn recipe() -> Value {
    json!({"kind":"migra.ir","ir_version":1,
        "context":{"kind":"graph","project_id":"project_1","graph_id":"graph_1"},
        "change_id":"change_1","resources":[],"inputs":[],"secrets":[],
        "steps":[invoke("create"),batch()],"obligations":[],"reverse":[]})
}

fn component() -> Value {
    json!({"id":"compiler","version":"1.2.3","manifest":artifact(),"assets":[]})
}

fn reader_profile() -> Value {
    json!({"project_config":{"schema":schema_ref(),"normalizer":component(),"defaults":artifact()},
        "documents":[{"kind":"project","schema":schema_ref(),"normalizer":component(),"defaults":artifact()}]})
}

fn candidate() -> Value {
    json!({"kind":"migra.candidate","candidate_version":1,
        "context":{"kind":"graph","project_id":"project_1","graph_id":"graph_1"},
        "ir":artifact(),"source":artifact(),"source_digest":format!("sha256:{}", "2".repeat(64)),
        "lock":artifact(),"compiler":component(),"schemas":[schema_ref()],"assets":[],"provenance":artifact()})
}

fn effect() -> Value {
    json!({"effect_id":"effect_1","step":["backfill","update"],"dispatch":"sent",
        "completion":"committed","changes":"complete","output":{"kind":"unavailable","diagnostics":[]},
        "attempts":[{"attempt_id":"attempt_1","generation":"generation_1","profile":profile(),
            "status":"closed","cancel":"attempted","dispatch_fenced":true}],
        "evidence":[],"recovery":"reconcile_required"})
}

#[test]
fn public_values_keep_literal_object_null_marker_distinct_from_expression_null() {
    for value in [
        json!(true),
        json!(0),
        json!(-9007199254740991_i64),
        json!(9007199254740991_i64),
        json!("2026-11-03"),
        json!([false, 1, "text"]),
        json!({"kind":"null","value":"ordinary object"}),
    ] {
        valid::<PublicValue>(value);
    }
    for invalid in [
        Value::Null,
        json!(0.5),
        json!(9007199254740992_i64),
        json!(-9007199254740992_i64),
        json!([null]),
        json!({"nested":null}),
    ] {
        assert!(!accepts::<PublicValue>(&invalid), "{invalid}");
    }
    valid::<ValueExpr>(json!({"kind":"null"}));
    valid::<ValueExpr>(json!({"kind":"literal","value":{"kind":"null"}}));
    assert!(!accepts::<ValueExpr>(
        &json!({"kind":"literal","value":null})
    ));
    assert!(!accepts::<ValueExpr>(&json!({"kind":"null","value":null})));
    // JSON Schema's mathematical integer definition also permits 1.0; the
    // typed decoding step preserves the source profile's no-float distinction.
    for raw in ["1.0", "1e0", "-0.0", "[1.0]", r#"{"value":1.0}"#] {
        assert!(serde_json::from_str::<PublicValue>(raw).is_err(), "{raw}");
    }
}

#[test]
fn pointers_and_step_components_preserve_rfc6901_and_container_identity() {
    for pointer in ["", "/", "/a~1b/~0tilde", "/한글/0"] {
        valid::<Pointer>(json!(pointer));
    }
    for pointer in ["a/b", "#/a", "/a~", "/a~2", "/a~01~3"] {
        assert!(!accepts::<Pointer>(&json!(pointer)), "{pointer}");
    }
    valid::<StepPath>(json!(["a/b", "c"]));
    valid::<StepPath>(json!(["a", "b/c"]));
    for invalid in [json!([]), json!("a/b/c"), json!(["a", ""])] {
        assert!(!accepts::<StepPath>(&invalid));
    }
}

#[test]
fn virtual_paths_and_inline_bytes_have_platform_independent_shapes() {
    for path in [
        "migra.toml",
        "changes/한글.toml",
        "native/a.sql",
        "a..b/file",
    ] {
        valid::<VirtualPath>(json!(path));
    }
    for path in [
        "",
        "/tmp/file",
        "C:/file",
        "C:\\file",
        "a\\b",
        "a//b",
        "a/",
        ".",
        "..",
        "./file",
        "../file",
        "a/./b",
        "a/../b",
        "a/..",
        "a\0b",
    ] {
        assert!(!accepts::<VirtualPath>(&json!(path)), "accepted {path:?}");
    }
    for value in ["", "Zg==", "Zm8=", "Zm9v"] {
        valid::<Base64Bytes>(json!(value));
    }
    for value in ["f", "Zg=", "Zm8", "-___", "Zg==\n"] {
        assert!(!accepts::<Base64Bytes>(&json!(value)), "{value:?}");
    }
}

#[test]
fn every_value_expression_has_closed_required_and_optional_fields() {
    let variants = [
        json!({"kind":"literal","value":1}),
        json!({"kind":"null"}),
        json!({"kind":"input","name":"key"}),
        json!({"kind":"input","name":"key","pointer":"/x"}),
        json!({"kind":"resource","name":"db"}),
        json!({"kind":"secret","name":"credential"}),
        json!({"kind":"step_output","step":["tx","insert"],"pointer":"/id"}),
    ];
    for value in variants {
        valid::<ValueExpr>(value.clone());
        let mut extra = value.clone();
        extra["unexpected"] = json!(true);
        assert!(!accepts::<ValueExpr>(&extra));
        assert!(serde_json::from_value::<ValueExpr>(extra).is_err());
    }
    for invalid in [
        json!({"kind":"input","name":"key","pointer":null}),
        json!({"kind":"input"}),
        json!({"kind":"step_output","step":["x"]}),
        json!({"kind":"eval","script":"do_work()"}),
    ] {
        assert!(!accepts::<ValueExpr>(&invalid));
    }
}

#[test]
fn names_preserve_user_naming_and_remain_distinct_from_identity_tokens() {
    for name in [
        "preview/한글-A",
        "edge/eu-42",
        "custom environment",
        "line\nbreak",
    ] {
        valid::<Name>(json!(name));
    }
    for invalid in ["", "name\0suffix"] {
        assert!(!accepts::<Name>(&json!(invalid)));
    }
    assert!(!accepts::<migra_contracts::OpaqueId>(&json!("line\nbreak")));
}

#[test]
fn locked_payload_does_not_accept_free_json_or_invalid_binding_pointers() {
    valid::<SchemaBoundPayload>(payload());
    let mut bound = payload();
    bound["bindings"] = json!({"/parameters/id":{"kind":"input","name":"id"}});
    valid::<SchemaBoundPayload>(bound.clone());
    bound["bindings"] = json!({"not-a-pointer":{"kind":"input","name":"id"}});
    assert!(!accepts::<SchemaBoundPayload>(&bound));
    for invalid in [
        json!({"sql":"select 1"}),
        json!({"schema":schema_ref(),"template":{},"bindings":{}}),
    ] {
        assert!(!accepts::<SchemaBoundPayload>(&invalid));
    }
}

#[test]
fn full_runtime_reference_fixes_adapter_descriptor_and_runtime_bytes() {
    valid::<FixedRuntimeProfileRef>(profile());
    for key in ["adapter_id", "descriptor", "profile_id", "runtime_manifest"] {
        let mut value = profile();
        value.as_object_mut().unwrap().remove(key);
        assert!(!accepts::<FixedRuntimeProfileRef>(&value), "missing {key}");
    }
    assert!(!accepts::<FixedRuntimeProfileRef>(
        &json!({"id":"profile_1","revision":1,
        "digest":format!("sha256:{}", "0".repeat(64))})
    ));
}

#[test]
fn recovery_variants_preserve_proof_kind_and_exact_duration_representation() {
    for value in [
        json!({"kind":"none"}),
        json!({"kind":"transaction_receipt","receipt_schema":schema_ref()}),
        json!({"kind":"provider_idempotency","key_input":{"kind":"input","name":"id"},"validity":"1000","lookup":payload()}),
        json!({"kind":"effect_probe","probe":payload(),"coverage":coverage()}),
        json!({"kind":"resumable_executor","checkpoint_schema":schema_ref(),"protocol":payload()}),
    ] {
        valid::<RecoveryContract>(value.clone());
        let mut invalid = value;
        invalid["automatic_retry"] = json!(true);
        assert!(!accepts::<RecoveryContract>(&invalid));
    }
    assert!(!accepts::<RecoveryContract>(
        &json!({"kind":"provider_idempotency", "key_input":{"kind":"null"},"validity":1000,"lookup":payload()})
    ));
    assert!(!accepts::<RecoveryContract>(
        &json!({"kind":"none","receipt_schema":schema_ref()})
    ));
}

#[test]
fn operation_fields_preserve_transaction_completion_and_capability_axes() {
    valid::<Operation>(operation());
    for field in [
        "type",
        "version",
        "schema",
        "resource",
        "payload",
        "effects",
        "transaction",
        "completion",
        "recovery",
        "required_capabilities",
    ] {
        let mut invalid = operation();
        invalid.as_object_mut().unwrap().remove(field);
        assert!(!accepts::<Operation>(&invalid), "missing {field}");
    }
    for (field, value) in [
        ("version", json!(0)),
        ("output", Value::Null),
        ("transaction", json!("auto")),
        ("completion", json!("exit_zero")),
        ("required_capabilities", json!(["receipt", "receipt"])),
    ] {
        let mut invalid = operation();
        invalid[field] = value;
        assert!(!accepts::<Operation>(&invalid), "invalid {field}");
    }
}

#[test]
fn step_container_grammars_exclude_nested_batch_and_nested_atomic() {
    valid::<Step>(invoke("insert"));
    valid::<Step>(atomic());
    valid::<Step>(batch());
    let assert_step = json!({"kind":"assert","header":{"id":"check","needs":[]},
        "probe":operation(),"expect":{"kind":"boolean","value":true},"coverage":coverage(),"on_unknown":"block"});
    valid::<Step>(assert_step.clone());
    let mut invalid = atomic();
    invalid["steps"] = json!([atomic()]);
    assert!(!accepts::<Step>(&invalid));
    invalid = atomic();
    invalid["steps"] = json!([batch()]);
    assert!(!accepts::<Step>(&invalid));
    invalid = batch();
    invalid["body"] = json!([batch()]);
    assert!(!accepts::<Step>(&invalid));
    invalid = assert_step;
    invalid["on_unknown"] = json!("continue");
    assert!(!accepts::<Step>(&invalid));
}

#[test]
fn batch_limits_and_dependency_sets_are_lossless_and_nonzero() {
    for field in ["batch_size", "concurrency"] {
        let mut value = batch();
        value["budget"][field] = json!("18446744073709551615");
        assert!(accepts::<BatchStep>(&value));
        for invalid in [
            json!("0"),
            json!(0),
            json!("01"),
            json!("18446744073709551616"),
        ] {
            value["budget"][field] = invalid;
            assert!(!accepts::<BatchStep>(&value), "{field}");
        }
    }
    let mut duplicate = invoke("b");
    duplicate["header"]["needs"] = json!(["a", "a"]);
    assert!(!accepts::<Step>(&duplicate));
    let mut sequentially_independent = recipe();
    sequentially_independent["steps"] = json!([invoke("a"), invoke("b")]);
    valid::<RecipeIr>(sequentially_independent);
}

#[test]
fn recipe_and_candidate_are_distinct_fixed_artifact_kinds() {
    valid::<RecipeIr>(recipe());
    valid::<CandidateManifest>(candidate());
    for (field, value) in [("kind", json!("migra.plan")), ("ir_version", json!(2))] {
        let mut invalid = recipe();
        invalid[field] = value;
        assert!(!accepts::<RecipeIr>(&invalid));
    }
    let mut value = candidate();
    value["writer_attempt"] = Value::Null;
    assert!(!accepts::<CandidateManifest>(&value));
    value = candidate();
    value["context"] = json!({"kind":"graph","project_id":"p","graph_id":"g","intent":{"kind":"scope","to_scope_revision":"r"}});
    assert!(!accepts::<CandidateManifest>(&value));
    value = candidate();
    value["candidate_version"] = json!(2);
    assert!(!accepts::<CandidateManifest>(&value));
}

#[test]
fn document_reader_profiles_preserve_versionless_project_and_explicit_dsl_one() {
    let mut value = json!({"kind":"project","schema":schema_ref(),"normalizer":component(),"defaults":artifact()});
    valid::<DocumentProfile>(value.clone());
    value["dsl_version"] = json!(1);
    assert!(!accepts::<DocumentProfile>(&value));
    for kind in ["fragment", "change", "test_suite", "values", "targets"] {
        value["kind"] = json!(kind);
        value["dsl_version"] = json!(1);
        valid::<DocumentProfile>(value.clone());
        value["dsl_version"] = json!(2);
        assert!(!accepts::<DocumentProfile>(&value));
        value["dsl_version"] = Value::Null;
        assert!(!accepts::<DocumentProfile>(&value));
        value.as_object_mut().unwrap().remove("dsl_version");
        assert!(!accepts::<DocumentProfile>(&value));
    }
}

#[test]
fn fixed_components_reject_mutable_latest_and_ranges() {
    for version in ["1.2.3", "1.2.3-beta.2+metadata"] {
        let mut value = component();
        value["version"] = json!(version);
        valid::<PinnedComponent>(value);
    }
    for version in [
        "latest",
        "^1.2.3",
        "~1.2.3",
        ">=1.2.3",
        "1.*",
        "1.2.3 || 2.0.0",
        "",
    ] {
        let mut value = component();
        value["version"] = json!(version);
        assert!(!accepts::<PinnedComponent>(&value), "{version}");
    }
}

#[test]
fn resource_plans_require_real_resource_bindings_without_fake_db_identity() {
    let value = json!({"kind":"resources","bindings":[{"resource":"artifact-bucket",
        "binding_ref":artifact(),"binding_revision":"revision_1","profile":profile(),
        "environment":"edge/임의 환경-42"}]});
    valid::<PlanSelection>(value.clone());
    assert!(!accepts::<PlanSelection>(
        &json!({"kind":"resources","bindings":[]})
    ));
    let mut invalid = value;
    invalid["bindings"][0]["graph_id"] = json!("fake");
    assert!(!accepts::<PlanSelection>(&invalid));
    for kind in [
        "Production",
        "Staging",
        "Dev",
        "Local",
        "arbitrary-new-environment",
    ] {
        valid::<ScalarTargetSelection>(
            json!({"registered_target_id":"t","scope_id":"s","graph_id":"g","environment":kind}),
        );
    }
}

#[test]
fn plan_intents_are_closed_and_scope_does_not_inherit_graph_goals() {
    let goal = json!({"kind":"binding_goal","binding_id":"binding_1"});
    for value in [
        json!({"kind":"forward","goal":goal}),
        json!({"kind":"down","goal":goal}),
        json!({"kind":"revert","change_id":"change_1"}),
        json!({"kind":"recover","from_run":"run_1"}),
        json!({"kind":"adopt","squash":{"kind":"exact","artifact":artifact()}}),
        json!({"kind":"baseline","state":artifact(),"management_scope":selector(),"initialize_authority":false}),
        json!({"kind":"repair","from_run":"run_1","correction_evidence":artifact()}),
        json!({"kind":"scope","to_scope_revision":"scope_r2"}),
        json!({"kind":"restore","source":artifact(),"concurrent_write_policy":artifact()}),
        json!({"kind":"prune","objects":[artifact()],"retention_scope":artifact()}),
    ] {
        valid::<PlanIntent>(value.clone());
        let mut extra = value;
        extra["run_now"] = json!(true);
        assert!(!accepts::<PlanIntent>(&extra));
    }
    assert!(!accepts::<PlanIntent>(
        &json!({"kind":"scope","to_scope_revision":"s","goal":goal})
    ));
    assert!(!accepts::<PlanIntent>(
        &json!({"kind":"automatic","goal":goal})
    ));
}

#[test]
fn committed_effect_with_missing_output_and_attempt_cancel_remains_representable() {
    valid::<EffectState>(effect());
    let value: EffectState = serde_json::from_value(effect()).unwrap();
    assert_eq!(value.completion, CompletionKnowledge::Committed);
    assert!(matches!(value.output, OutputKnowledge::Unavailable { .. }));
    assert_eq!(value.attempts[0].cancel, CancellationKnowledge::Attempted);
    assert!(value.attempts[0].dispatch_fenced);
    for field in [
        "dispatch",
        "completion",
        "changes",
        "output",
        "attempts",
        "recovery",
    ] {
        let mut invalid = effect();
        invalid.as_object_mut().unwrap().remove(field);
        assert!(!accepts::<EffectState>(&invalid));
    }
    let mut no_implicit_success = effect();
    no_implicit_success["completion"] = json!("cancelled");
    assert!(!accepts::<EffectState>(&no_implicit_success));
}

#[test]
fn every_transition_requires_revision_and_keeps_attempt_generation_on_controls() {
    let prepared_attempt = json!({"attempt_id":"attempt_1","generation":"generation_1",
        "profile":profile(),"status":"prepared","cancel":"none","dispatch_fenced":false});
    let mut prepared_effect = effect();
    prepared_effect["dispatch"] = json!("not_started");
    prepared_effect["completion"] = json!("pending");
    prepared_effect["changes"] = json!("none");
    prepared_effect["output"] = json!({"kind":"unknown"});
    prepared_effect["attempts"] = json!([]);
    prepared_effect["recovery"] = json!("open");
    let values = [
        json!({"kind":"prepare","expected_revision":"r1","effect":prepared_effect,"attempt":prepared_attempt}),
        json!({"kind":"dispatch_intent","expected_revision":"r1","effect_id":"e","attempt_id":"a"}),
        json!({"kind":"observe","expected_revision":"r1","fact":{"effect_id":"e","attempt_id":"a","generation":"gen", "dispatch":"unknown","completion":"unknown","changes":"unknown","output":{"kind":"unknown"},"evidence":[]}}),
        json!({"kind":"store_output","expected_revision":"r1","effect_id":"e","values":[],"evidence":[]}),
        json!({"kind":"request_cancel","expected_revision":"r1","effect_id":"e","attempt_id":"a","generation":"gen","transmitted":true,"evidence":[]}),
        json!({"kind":"close_attempt","expected_revision":"r1","effect_id":"e","attempt_id":"a","generation":"gen","resource_state":"unknown","evidence":[]}),
        json!({"kind":"reconcile_boundary","expected_revision":"r1","effect_id":"e","evidence":[],"original_writer_stopped":false,"original_guard_released":false,"current_preconditions":{"kind":"unknown","diagnostics":[],"evidence":[]}}),
        json!({"kind":"recovery_claim","expected_revision":"r1","owner":"run_2"}),
        json!({"kind":"recovery_release","expected_revision":"r1","owner":"run_2","resume_allowed":false,"evidence":[]}),
    ];
    for value in values {
        valid::<TransitionEvent>(value.clone());
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove("expected_revision");
        assert!(!accepts::<TransitionEvent>(&missing));
        if value.get("generation").is_some() {
            let mut missing = value;
            missing.as_object_mut().unwrap().remove("generation");
            assert!(!accepts::<TransitionEvent>(&missing));
        }
    }
}

#[test]
fn squash_rewrite_dispositions_require_their_own_proof_shape() {
    let source = json!({"candidate":artifact(),"step":["create"]});
    let rule = json!({"id":"rewrite_1","version":1,"manifest":artifact()});
    valid::<SquashOperationMapping>(
        json!({"disposition":"preserve","source":source,"replacement":[],"evidence":[]}),
    );
    valid::<SquashOperationMapping>(
        json!({"disposition":"replace","source":source,"replacement":[source],"rule":rule,"evidence":[artifact()]}),
    );
    valid::<SquashOperationMapping>(
        json!({"disposition":"omit","source":source,"replacement":[],"rule":rule,"evidence":[artifact()]}),
    );
    for invalid in [
        json!({"disposition":"preserve","source":source,"replacement":[source],"evidence":[]}),
        json!({"disposition":"replace","source":source,"replacement":[],"rule":rule,"evidence":[artifact()]}),
        json!({"disposition":"replace","source":source,"replacement":[source],"evidence":[artifact()]}),
        json!({"disposition":"omit","source":source,"replacement":[],"rule":rule,"evidence":[]}),
        json!({"disposition":"omit","source":source,"replacement":[source],"rule":rule,"evidence":[artifact()]}),
    ] {
        assert!(!accepts::<SquashOperationMapping>(&invalid));
    }
}

#[test]
fn squash_current_predicate_does_not_substitute_for_an_original_execution_receipt() {
    let mut value = json!({"source":{"id":"obligation_1","revision":"r1"},
        "mode":"current_predicate","predicate":payload(),"evidence":[artifact()]});
    valid::<SquashObligationMapping>(value.clone());
    value.as_object_mut().unwrap().remove("predicate");
    assert!(!accepts::<SquashObligationMapping>(&value));
    value["mode"] = json!("original_receipt");
    valid::<SquashObligationMapping>(value.clone());
    value["replacement"] = Value::Null;
    assert!(!accepts::<SquashObligationMapping>(&value));
    let mut entry = json!({"structure":artifact(),"required_obligations":[],"required_receipts":[],
        "predicates":[],"active_or_unknown_effects":"require_reconciliation","empty_target":false});
    valid::<SquashEntryCondition>(entry.clone());
    entry["active_or_unknown_effects"] = json!("ignore");
    assert!(!accepts::<SquashEntryCondition>(&entry));
}

#[test]
fn squash_routes_keep_original_recovery_and_unsupported_entries_explicit() {
    for value in [
        json!({"kind":"original_continue","recipes":[artifact()]}),
        json!({"kind":"optimized","candidate":artifact()}),
        json!({"kind":"bridge","candidate":artifact()}),
        json!({"kind":"bootstrap","candidate":artifact()}),
        json!({"kind":"recover_first","original_closure":[artifact()]}),
        json!({"kind":"unsupported","diagnostics":[]}),
    ] {
        valid::<SquashRoute>(value.clone());
        let mut invalid = value;
        invalid["fallback"] = json!("bootstrap");
        assert!(!accepts::<SquashRoute>(&invalid));
    }
    assert!(!accepts::<SquashVerificationReport>(
        &json!({"verified":true})
    ));
}

#[test]
fn durable_unknown_project_request_preserves_original_operation_without_new_dispatch() {
    let value = json!({"kind":"migra.project_request","format_version":1,"request_id":"req_1",
        "meaning_digest":format!("sha256:{}", "3".repeat(64)),
        "workflow":{"kind":"build","draft_id":"draft_1","draft_revision":"r1","graph_id":"g"},
        "state":{"kind":"unknown","operation_id":"original_op","compile_attempt":"original_attempt",
            "evidence":[],"reconcile":artifact()}});
    valid::<ProjectRequestRecord>(value.clone());
    let mut invalid = value.clone();
    invalid["state"]["restart"] = json!(true);
    assert!(!accepts::<ProjectRequestRecord>(&invalid));
    invalid = value;
    invalid["state"]["compile_attempt"] = Value::Null;
    assert!(!accepts::<ProjectRequestRecord>(&invalid));
}

#[test]
fn partial_plan_set_keeps_rejected_and_unknown_children_typed() {
    let selection = json!({"registered_target_id":"t","scope_id":"s","graph_id":"g"});
    let error = json!({"code":"unavailable","diagnostics":[],"retry":"after_dependency","phase":"observation"});
    let value = json!({"kind":"migra.plan_set","format_version":1,"request_id":"req_1",
        "meaning_digest":format!("sha256:{}", "4".repeat(64)),"children":[
            {"kind":"rejected","selection":selection,"error":error},
            {"kind":"unknown","selection":selection,"request_id":"child_req","meaning_digest":format!("sha256:{}", "5".repeat(64)),"evidence":[],"reconcile":artifact()}]});
    valid::<PlanSetIndex>(value.clone());
    valid::<PlanOutcome>(
        json!({"kind":"set","index":artifact(),"result":value,"completeness":"unknown"}),
    );
    assert!(!accepts::<PlanChildOutcome>(
        &json!({"kind":"rejected","selection":selection,"error":"connection failed"})
    ));
}

#[test]
fn bound_plan_manifest_fixes_candidate_inputs_identity_and_runtime_without_authority_handles() {
    let value = json!({"kind":"migra.plan","plan_version":1,"candidate":artifact(),"project_id":"p",
        "intent":{"kind":"forward","goal":{"kind":"binding_goal","binding_id":"binding_1"}},
        "bindings":[{"resource":"files","identity":{"kind":"resource","identity_schema":schema_ref(),
            "identity":artifact(),"authority":artifact(),"revision":"identity_r1"},
            "binding_ref":artifact(),"binding_revision":"binding_r1","selector":selector(),"profile":profile()}],
        "plan_inputs":[],"semantic_secrets":[],"observations":[{"id":"precondition_1",
            "condition":{"kind":"not_checked","reason":"plan_observation_deferred"},"recheck":"guard_required"}],
        "guard_contracts":[artifact()],"policy":artifact(),"execution":artifact(),"obligations":[],
        "retention":[artifact()]});
    valid::<BoundPlanManifest>(value.clone());
    for field in [
        "kind",
        "plan_version",
        "candidate",
        "project_id",
        "intent",
        "bindings",
        "plan_inputs",
        "semantic_secrets",
        "observations",
        "guard_contracts",
        "policy",
        "execution",
        "obligations",
        "retention",
    ] {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(!accepts::<BoundPlanManifest>(&missing), "missing {field}");
    }
    let mut secret_handle = value.clone();
    secret_handle["auth_handle"] = json!("not-wire-safe");
    assert!(!accepts::<BoundPlanManifest>(&secret_handle));
    let mut nullable = value;
    nullable["recovery_link"] = Value::Null;
    assert!(!accepts::<BoundPlanManifest>(&nullable));
}

#[test]
fn run_state_preserves_unknown_conditions_recovery_owner_and_stop_fence_separately() {
    let value = json!({"run_id":"run_1","plan":artifact(),"revision":"r1","effects":[effect()],
        "conditions":{"post":{"kind":"unknown","diagnostics":[],"evidence":[]}},
        "admission":"admitted","recovery_owner":"recovery_1","stop_new_dispatch":true});
    valid::<RunState>(value.clone());
    for field in [
        "run_id",
        "plan",
        "revision",
        "effects",
        "conditions",
        "admission",
        "stop_new_dispatch",
    ] {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(!accepts::<RunState>(&missing), "missing {field}");
    }
    let mut invalid = value;
    invalid["recovery_owner"] = Value::Null;
    assert!(!accepts::<RunState>(&invalid));
    for timestamp in ["2026-11-03T00:00:00Z", "2026-11-03T00:00:00.123Z"] {
        valid::<Timestamp>(json!(timestamp));
    }
    for timestamp in [
        "2026-11-03",
        "2026-13-03T00:00:00Z",
        "2026-11-03T00:00:00+09:00",
    ] {
        assert!(!accepts::<Timestamp>(&json!(timestamp)), "{timestamp}");
    }
}

#[test]
fn squash_manifest_keeps_range_lineage_entry_reverse_and_retention_sections_mandatory() {
    let source = json!({"candidate":artifact(),"step":["create"]});
    let value = json!({"kind":"migra.squash","format_version":1,"squash_id":"squash_1",
        "source_graph":artifact(),"source_catalog_revision":"r1","source_artifacts":[artifact()],
        "parent_squashes":[],"leaf_lineage":[{"leaf":artifact(),"through":[]}],
        "range":{"nodes":[{"id":"v0","artifact":artifact(),"state":artifact()},
            {"id":"v1","artifact":artifact(),"state":artifact()}],
            "edges":[{"id":"e01","from":"v0","to":"v1","recipe":artifact()}],
            "entries":["v0"],"exits":["v1"],"retained_internal_goals":[],"external_dependencies":[]},
        "operations":[{"disposition":"preserve","source":source,"replacement":[],"evidence":[]}],
        "entries":[{"id":"v0","condition":{"structure":artifact(),"required_obligations":[],
            "required_receipts":[],"predicates":[],"active_or_unknown_effects":"require_reconciliation",
            "empty_target":false},"route":{"kind":"original_continue","recipes":[artifact()]},
            "obligations":[],"required_inputs":[],"profile":profile()}],
        "rewrites":[],"preserved_segments":[],"reverse_checkpoints":[],"support_policy":artifact(),
        "compiler":component(),"profiles":[profile()],"schemas":[schema_ref()],
        "retained_assets":[artifact()],"provenance":artifact()});
    valid::<SquashManifest>(value.clone());
    for field in [
        "kind",
        "format_version",
        "squash_id",
        "source_graph",
        "source_catalog_revision",
        "source_artifacts",
        "parent_squashes",
        "leaf_lineage",
        "range",
        "operations",
        "entries",
        "rewrites",
        "preserved_segments",
        "reverse_checkpoints",
        "support_policy",
        "compiler",
        "profiles",
        "schemas",
        "retained_assets",
        "provenance",
    ] {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(!accepts::<SquashManifest>(&missing), "missing {field}");
    }
    let mut verified = value.clone();
    verified["verified"] = json!(true);
    assert!(!accepts::<SquashManifest>(&verified));
    let mut duplicate = value;
    duplicate["range"]["entries"] = json!(["v0", "v0"]);
    assert!(!accepts::<SquashManifest>(&duplicate));
}

#[test]
fn source_map_locations_use_decimal_raw_bytes_and_positive_display_coordinates() {
    let value = json!({"pointer":"/name","primary":{"path":"migra.toml","raw_start":"0","raw_end":"3",
        "line":"1","column":"1"},"related":[{"path":"migra.toml","raw_start":"8","raw_end":"11",
        "line":"2","column":"1"}]});
    valid::<SourceMapEntry>(value.clone());
    for (field, wrong) in [
        ("raw_start", json!(0)),
        ("raw_end", json!("-1")),
        ("line", json!("0")),
        ("column", json!("0")),
    ] {
        let mut invalid = value.clone();
        invalid["primary"][field] = wrong;
        assert!(!accepts::<SourceMapEntry>(&invalid), "{field}");
    }
}

#[test]
fn static_check_reports_cannot_claim_target_native_or_writer_execution() {
    let mut value = json!({"documents":[],"layers":[{"layer":"toml_syntax","status":"passed","diagnostics":[]},
        {"layer":"live_target","status":"not_checked","diagnostics":[]}],"locked":false,
        "reader":{"kind":"builtin_baseline","profile":reader_profile(),"release":artifact()},
        "checked_snapshot":format!("sha256:{}", "5".repeat(64)),"diagnostics":[]});
    valid::<CheckReport>(value.clone());
    value["locked"] = json!(true);
    assert!(!accepts::<CheckReport>(&value));
    value["locked"] = json!(false);
    for layer in ["native_runtime", "live_target", "external_writer"] {
        value["layers"][1]["layer"] = json!(layer);
        for status in ["passed", "failed", "unknown"] {
            value["layers"][1]["status"] = json!(status);
            assert!(!accepts::<CheckReport>(&value), "{layer} {status}");
        }
        value["layers"][1]["status"] = json!("not_checked");
    }
    value["reader"] = json!({"kind":"locked","profile":reader_profile(),"lock":artifact()});
    value["locked"] = json!(true);
    valid::<CheckReport>(value);
}

#[test]
fn format_report_retains_revision_and_requires_comment_preservation() {
    let value = json!({"source":"migra.toml","expected_source_revision":"r1",
        "original_digest":format!("sha256:{}", "0".repeat(64)),"formatted":"Zg==",
        "formatted_digest":format!("sha256:{}", "1".repeat(64)),"changed":true,
        "normalized_before":format!("sha256:{}", "2".repeat(64)),
        "normalized_after":format!("sha256:{}", "2".repeat(64)),
        "preserved_comments":true,"diagnostics":[]});
    valid::<FormatReport>(value.clone());
    let mut stale_unconditional = value.clone();
    stale_unconditional
        .as_object_mut()
        .unwrap()
        .remove("expected_source_revision");
    assert!(!accepts::<FormatReport>(&stale_unconditional));
    let mut lost_comments = value;
    lost_comments["preserved_comments"] = json!(false);
    assert!(!accepts::<FormatReport>(&lost_comments));
}

#[test]
fn upgrade_lock_proposal_is_atomic_as_data_and_semantic_change_demands_new_candidate() {
    let mut value = json!({"sources":[],"differences":[],"issues":[],"requires_new_candidate":false,
        "original_snapshot":format!("sha256:{}", "0".repeat(64)),"target":reader_profile(),"diagnostics":[]});
    valid::<UpgradeReport>(value.clone());
    value["proposed_lock"] = artifact();
    assert!(!accepts::<UpgradeReport>(&value));
    value["proposed_lock_bytes"] = json!("Zg==");
    valid::<UpgradeReport>(value.clone());
    let mut bytes_only = value.clone();
    bytes_only.as_object_mut().unwrap().remove("proposed_lock");
    assert!(!accepts::<UpgradeReport>(&bytes_only));
    value["proposed_lock_bytes"] = Value::Null;
    assert!(!accepts::<UpgradeReport>(&value));
    value["proposed_lock_bytes"] = json!("Zg==");
    value["differences"] = json!([{"source":"migra.toml","destination":"upgraded/migra.toml",
        "before":format!("sha256:{}", "0".repeat(64)),"after":format!("sha256:{}", "1".repeat(64)),
        "semantic_change":true,"diagnostics":[]}]);
    assert!(!accepts::<UpgradeReport>(&value));
    value["requires_new_candidate"] = json!(true);
    valid::<UpgradeReport>(value);
}
