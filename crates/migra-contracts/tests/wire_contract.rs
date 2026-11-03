#![cfg(feature = "schema")]

use migra_contracts::{CommandDiagnostic, DiagnosticParameterValue, NextAction, ResultEnvelope};
use schemars::schema_for;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[path = "support/catalog.rs"]
mod catalog_support;

fn envelope_schema() -> Value {
    serde_json::to_value(schema_for!(ResultEnvelope<Value>)).unwrap()
}

fn accepts(schema: &Value, instance: &Value) -> bool {
    jsonschema::draft202012::options()
        .build(schema)
        .unwrap()
        .is_valid(instance)
}

fn diagnostic() -> Value {
    json!({
        "code": "migra.execution.outcome_unknown", "severity": "error",
        "message": "The effect outcome is unknown.", "parameters": {},
        "path": {"kind": "none"}, "related": [], "redacted_details": {},
        "scope": {"kind": "run", "run_id": "run_1", "effect_id": "effect_1"},
        "retry": "reconcile_first",
        "error": {"category": "unknown", "phase": "observation"}
    })
}

fn envelope() -> Value {
    json!({
        "api_version": 1, "command": ["run", "show"],
        "invocation_id": "invocation_1", "request_id": null,
        "outcome": "succeeded", "effect_status": "none",
        "condition_status": "not_checked", "data": {"subject_state": "unknown"},
        "diagnostics": [], "next_actions": []
    })
}

#[test]
fn envelope_has_exactly_the_required_transport_fields() {
    let schema = envelope_schema();
    let value = envelope();
    let fields = [
        "api_version",
        "command",
        "invocation_id",
        "request_id",
        "outcome",
        "effect_status",
        "condition_status",
        "data",
        "diagnostics",
        "next_actions",
    ];
    assert_eq!(value.as_object().unwrap().len(), fields.len());
    assert!(accepts(&schema, &value));
    for field in fields {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            !accepts(&schema, &missing),
            "missing required field: {field}"
        );
    }
    let decoded: ResultEnvelope<Value> = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), value);
}

#[test]
fn required_nullable_values_accept_null_without_becoming_optional() {
    let schema = envelope_schema();
    let mut value = envelope();
    value["data"] = Value::Null;
    assert!(accepts(&schema, &value));
    value["request_id"] = json!("request_1");
    assert!(accepts(&schema, &value));
    value["request_id"] = json!(1);
    assert!(!accepts(&schema, &value));
}

#[test]
fn only_initial_rejection_can_have_no_resolved_command() {
    let schema = envelope_schema();
    let mut early = envelope();
    early["command"] = json!([]);
    early["outcome"] = json!("rejected");
    early["data"] = Value::Null;
    let mut input_error = diagnostic();
    input_error["code"] = json!("migra.input.invalid");
    input_error["message"] = json!("The command input is invalid.");
    input_error["scope"] = json!({"kind":"invocation"});
    input_error["error"] = json!({"category":"input","phase":"before_dispatch"});
    input_error["retry"] = json!("after_input");
    early["diagnostics"] = json!([input_error]);
    assert!(accepts(&schema, &early));
    for outcome in ["succeeded", "accepted", "incomplete", "failed"] {
        let mut invalid = early.clone();
        invalid["outcome"] = json!(outcome);
        assert!(!accepts(&schema, &invalid), "unresolved command: {outcome}");
    }
    early["outcome"] = json!("rejected");
    early["effect_status"] = json!("complete");
    assert!(!accepts(&schema, &early));
}

#[test]
fn incomplete_or_failed_commands_retain_an_error_diagnostic() {
    let schema = envelope_schema();
    for outcome in ["failed", "rejected", "incomplete"] {
        let mut value = envelope();
        value["outcome"] = json!(outcome);
        assert!(
            !accepts(&schema, &value),
            "missing error diagnostic for {outcome}"
        );
        let mut warning = diagnostic();
        warning["severity"] = json!("warning");
        value["diagnostics"] = json!([warning]);
        assert!(
            !accepts(&schema, &value),
            "warning-only failure for {outcome}"
        );
        value["diagnostics"] = json!([diagnostic()]);
        assert!(accepts(&schema, &value));
    }
}

#[test]
fn producer_schema_and_serde_reject_unknown_fields_and_states() {
    let schema = envelope_schema();
    let mut value = envelope();
    value["invented_result"] = json!(true);
    assert!(!accepts(&schema, &value));
    assert!(serde_json::from_value::<ResultEnvelope<Value>>(value).is_err());
    for (field, invalid) in [
        ("api_version", json!(2)),
        ("outcome", json!("maybe")),
        ("effect_status", json!("none_proven")),
        ("condition_status", json!("probably")),
        ("invocation_id", json!("")),
        ("command", json!([""])),
    ] {
        let mut value = envelope();
        value[field] = invalid;
        assert!(!accepts(&schema, &value), "invalid {field}");
    }
}

/// Independent output consumer accepts additive fields, but keeps closed states.
#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum ConsumerOutcomeV1 {
    Succeeded,
    Accepted,
    Incomplete,
    Rejected,
    Failed,
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum ConsumerEffectV1 {
    None,
    NotStarted,
    Partial,
    Complete,
    Unknown,
}

#[derive(Deserialize)]
struct ConsumerProjection {
    outcome: ConsumerOutcomeV1,
    effect_status: ConsumerEffectV1,
}

#[test]
fn consumer_tolerates_additive_result_fields_without_accepting_new_states() {
    let mut value = envelope();
    value["future_metadata"] = json!({"observed": true});
    let consumer: ConsumerProjection = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(consumer.outcome, ConsumerOutcomeV1::Succeeded);
    assert_eq!(consumer.effect_status, ConsumerEffectV1::None);
    value["outcome"] = json!("future_success");
    assert!(serde_json::from_value::<ConsumerProjection>(value).is_err());
}

#[test]
fn version_one_closed_state_sets_cannot_expand_silently() {
    let cases = [
        (
            serde_json::to_value(schema_for!(migra_contracts::CommandOutcome)).unwrap(),
            vec!["succeeded", "accepted", "incomplete", "rejected", "failed"],
        ),
        (
            serde_json::to_value(schema_for!(migra_contracts::EffectStatus)).unwrap(),
            vec!["none", "not_started", "partial", "complete", "unknown"],
        ),
        (
            serde_json::to_value(schema_for!(migra_contracts::ConditionStatus)).unwrap(),
            vec!["not_checked", "satisfied", "unsatisfied", "unknown"],
        ),
        (
            serde_json::to_value(schema_for!(migra_contracts::Retry)).unwrap(),
            vec![
                "never",
                "same_request",
                "reconcile_first",
                "after_input",
                "after_dependency",
            ],
        ),
        (
            serde_json::to_value(schema_for!(migra_contracts::FailureCategory)).unwrap(),
            vec![
                "input",
                "unsupported",
                "authority",
                "conflict",
                "execution",
                "unknown",
                "incomplete",
                "dependency",
                "internal",
            ],
        ),
        (
            serde_json::to_value(schema_for!(migra_contracts::Phase)).unwrap(),
            vec![
                "before_dispatch",
                "observation",
                "materialization",
                "reporting",
            ],
        ),
        (
            serde_json::to_value(schema_for!(migra_contracts::Program)).unwrap(),
            vec!["migra", "migra-install"],
        ),
    ];
    for (schema, mut expected) in cases {
        let mut actual: Vec<_> = schema["enum"]
            .as_array()
            .expect("closed string enum")
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        actual.sort_unstable();
        expected.sort_unstable();
        assert_eq!(
            actual, expected,
            "API v1 enum changed; assess a new protocol major"
        );
    }
}

#[test]
fn diagnostic_shape_is_typed_and_error_severity_requires_category_phase() {
    let schema = serde_json::to_value(schema_for!(CommandDiagnostic)).unwrap();
    let value = diagnostic();
    assert!(accepts(&schema, &value));
    let decoded: CommandDiagnostic = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), value);
    for field in [
        "code",
        "severity",
        "message",
        "parameters",
        "path",
        "related",
        "redacted_details",
        "scope",
        "retry",
        "error",
    ] {
        let mut invalid = value.clone();
        invalid.as_object_mut().unwrap().remove(field);
        assert!(!accepts(&schema, &invalid), "missing diagnostic {field}");
    }
    for (field, invalid_value) in [
        ("code", json!("provider.runtime.failed")),
        ("retry", json!("always")),
        ("error", json!({"category":"unknown", "phase":"during"})),
        (
            "error",
            json!({"category":"http_500", "phase":"observation"}),
        ),
    ] {
        let mut invalid = value.clone();
        invalid[field] = invalid_value;
        assert!(!accepts(&schema, &invalid));
    }
    for field in ["error", "facts"] {
        let mut invalid = value.clone();
        invalid[field] = Value::Null;
        assert!(!accepts(&schema, &invalid), "optional non-null {field}");
    }
}

#[test]
fn parameter_variants_have_exact_shapes_and_decimal_u64_bounds() {
    let schema = serde_json::to_value(schema_for!(DiagnosticParameterValue)).unwrap();
    for value in [
        json!({"kind":"bool","value":false}),
        json!({"kind":"id_ref","namespace":"run","value":"run_1"}),
        json!({"kind":"unavailable","reason":"withheld"}),
        json!({"kind":"uint_bounded","value":"18446744073709551615"}),
    ] {
        assert!(accepts(&schema, &value), "valid parameter {value}");
        assert!(serde_json::from_value::<DiagnosticParameterValue>(value).is_ok());
    }
    for value in [
        json!({"kind":"bool","value":"false"}),
        json!({"kind":"text_safe","value":"\u{1b}[31mcredential"}),
        json!({"kind":"unavailable","reason":"withheld","value":"secret"}),
        json!({"kind":"unavailable","reason":"unknown_reason"}),
        json!({"kind":"uint_bounded","value":"18446744073709551616"}),
        json!({"kind":"uint_bounded","value":"00"}),
        json!({"kind":"uint_bounded","value":42}),
        json!({"kind":"arbitrary_json","value":{}}),
    ] {
        assert!(!accepts(&schema, &value), "invalid parameter {value}");
    }
}

#[test]
fn decimal_schema_matches_independent_integer_bounds() {
    let schema = serde_json::to_value(schema_for!(migra_contracts::UInt64Decimal)).unwrap();
    let mut candidates = vec![
        0_u128,
        1,
        u64::MAX as u128 - 1,
        u64::MAX as u128,
        u64::MAX as u128 + 1,
    ];
    for exponent in 1..=20 {
        let value = 10_u128.pow(exponent);
        candidates.extend([value - 1, value, value + 1]);
    }
    for value in candidates {
        assert_eq!(
            accepts(&schema, &json!(value.to_string())),
            value <= u64::MAX as u128,
            "decimal boundary {value}"
        );
    }
    for invalid in ["", "+1", "-1", "01", "0.0", " 1", "1\n", "1e3"] {
        assert!(
            !accepts(&schema, &json!(invalid)),
            "invalid decimal {invalid:?}"
        );
    }
}

#[test]
fn opaque_ids_reject_controls_without_restricting_user_naming_to_environments() {
    let schema = serde_json::to_value(schema_for!(migra_contracts::OpaqueId)).unwrap();
    for value in ["preview/alice", "edge/eu-2", "임의 이름", "custom-42"] {
        assert!(accepts(&schema, &json!(value)));
    }
    for value in ["", "id\0", "id\n", "id\u{1b}", "id\u{7f}", "id\u{9d}"] {
        assert!(!accepts(&schema, &json!(value)));
    }
}

#[test]
fn source_span_validation_preserves_fixed_byte_boundaries() {
    let digest = format!("sha256:{}", "0".repeat(64));
    for (start, end, valid) in [
        (0, 0, true),
        (0, 12, true),
        (3, 12, true),
        (12, 12, true),
        (13, 13, false),
        (4, 3, false),
        (0, 13, false),
    ] {
        let location: migra_contracts::Location = serde_json::from_value(json!({
            "kind":"source_span", "span": {
                "source":{"digest":digest,"byte_length":"12"},
                "start_byte":start.to_string(),"end_byte":end.to_string()
            }
        }))
        .unwrap();
        assert_eq!(
            catalog_support::validate_location(&location).is_ok(),
            valid,
            "span [{start},{end}) for 12-byte source"
        );
    }
}

#[test]
fn context_and_evidence_availability_never_accept_hidden_observed_values() {
    let schema = serde_json::to_value(schema_for!(migra_contracts::DiagnosticFactsDto)).unwrap();
    let value = json!({
        "origin":{"kind":"builtin","component":"app"},
        "responsibility":{"kind":"invocation"},
        "dispatch":{"kind":"not_applicable"},"effect":{"kind":"none"},
        "condition":{"kind":"not_checked"},
        "context_slots":{"request":{"availability":"not_created"}},
        "evidence_slots":{"receipt_observation":{"availability":"not_observed"}},
        "evidence_refs":[],"missing_facts":[]
    });
    assert!(accepts(&schema, &value));
    let mut invalid = value.clone();
    invalid["context_slots"]["request"]["value"] =
        json!({"kind":"identity","namespace":"request","value":"secret_request"});
    assert!(!accepts(&schema, &invalid));
    invalid = value.clone();
    invalid["evidence_slots"]["receipt_observation"] =
        json!({"availability":"available","evidence_refs":[]});
    assert!(!accepts(&schema, &invalid));
    invalid = value.clone();
    invalid["context_slots"]["request"] = json!({"availability":"observed"});
    assert!(!accepts(&schema, &invalid));
    invalid = value;
    invalid["evidence_slots"]["receipt_observation"]["evidence_refs"] = json!([]);
    assert!(!accepts(&schema, &invalid));
}

#[test]
fn recovery_action_identifies_program_and_never_accepts_shell_command() {
    let schema = serde_json::to_value(schema_for!(NextAction)).unwrap();
    let valid = json!({"program":"migra-install","command":["list"],"arguments":[],
        "required_inputs":[],"expected_revisions":[],"effects":[],"permissions":[]});
    assert!(accepts(&schema, &valid));
    assert!(serde_json::from_value::<NextAction>(valid.clone()).is_ok());
    for (field, invalid) in [
        ("program", json!("sh")),
        ("command", json!("migra-install list")),
        ("command", json!([])),
        ("arguments", json!("--installation id")),
    ] {
        let mut value = valid.clone();
        value[field] = invalid;
        assert!(!accepts(&schema, &value));
    }
    let mut missing = valid;
    missing.as_object_mut().unwrap().remove("program");
    assert!(!accepts(&schema, &missing));
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ExampleCommandData {
    has_changes: bool,
}

#[test]
fn generic_transport_does_not_replace_a_command_data_schema() {
    let shared = envelope_schema();
    let specific = serde_json::to_value(schema_for!(ResultEnvelope<ExampleCommandData>)).unwrap();
    let mut value = envelope();
    value["data"] = json!({"has_changes":true});
    assert!(accepts(&shared, &value));
    assert!(accepts(&specific, &value));
    value["data"] = json!({"arbitrary":"payload"});
    assert!(accepts(&shared, &value));
    assert!(!accepts(&specific, &value));
}

#[test]
fn checked_in_schemas_match_source_derives() {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas");
    let generated = [
        ("result-envelope-v1.schema.json", envelope_schema()),
        (
            "command-diagnostic-v1.schema.json",
            serde_json::to_value(schema_for!(CommandDiagnostic)).unwrap(),
        ),
        (
            "next-action-v1.schema.json",
            serde_json::to_value(schema_for!(NextAction)).unwrap(),
        ),
        (
            "diagnostic-facts-v1.schema.json",
            serde_json::to_value(schema_for!(migra_contracts::DiagnosticFactsDto)).unwrap(),
        ),
        (
            "diagnostic-parameter-v1.schema.json",
            serde_json::to_value(schema_for!(DiagnosticParameterValue)).unwrap(),
        ),
        (
            "diagnostic-catalog-v1.schema.json",
            serde_json::to_value(schema_for!(migra_contracts::catalog::CatalogSource)).unwrap(),
        ),
        (
            "assessment-facts-v1.schema.json",
            serde_json::to_value(schema_for!(migra_contracts::TypedFailureFacts)).unwrap(),
        ),
        (
            "assessment-policy-v1.schema.json",
            serde_json::to_value(schema_for!(migra_contracts::AssessmentPolicy)).unwrap(),
        ),
        (
            "assessment-cases-v1.schema.json",
            serde_json::to_value(schema_for!(migra_contracts::AssessmentCaseCorpus)).unwrap(),
        ),
        (
            "output-policy-v1.schema.json",
            serde_json::to_value(schema_for!(migra_contracts::OutputPolicy)).unwrap(),
        ),
        (
            "output-cases-v1.schema.json",
            serde_json::to_value(schema_for!(migra_contracts::OutputCaseCorpus)).unwrap(),
        ),
        (
            "output-facts-v1.schema.json",
            serde_json::to_value(schema_for!(migra_contracts::OutputFacts)).unwrap(),
        ),
        (
            "output-directive-v1.schema.json",
            serde_json::to_value(schema_for!(migra_contracts::OutputDirective)).unwrap(),
        ),
    ];
    for (name, value) in generated {
        let actual = std::fs::read_to_string(directory.join(name))
            .expect("run export_schemas after contract changes");
        assert!(
            actual == format!("{}\n", serde_json::to_string_pretty(&value).unwrap()),
            "schema drift: {name}; run export_schemas after contract changes"
        );
        jsonschema::draft202012::options().build(&value).unwrap();
    }
}
