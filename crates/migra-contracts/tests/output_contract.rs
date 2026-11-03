#![cfg(feature = "schema")]

#[path = "support/catalog.rs"]
mod catalog_support;
#[path = "support/output.rs"]
mod output_support;

use migra_contracts::*;
use schemars::schema_for;
use serde_json::{Value, json};
use std::collections::BTreeSet;

use catalog_support::toml_value;
use output_support::{KEYS, POLICY, evaluate, matches, validate_policy};
const CASES: &str = include_str!("../fixtures/output-cases.json");

fn policy() -> OutputPolicy {
    output_support::load_policy().unwrap()
}

fn corpus() -> OutputCaseCorpus {
    serde_json::from_str(CASES).unwrap()
}

#[test]
fn declarative_output_policy_and_independent_cases_agree() {
    let policy = policy();
    let corpus = corpus();
    assert_eq!(corpus.kind, "migra.output_cases");
    assert_eq!(corpus.api_version, 1);
    assert!(
        !corpus.provider_verified,
        "no emitter or provider exists in this contract crate"
    );
    let mut ids = BTreeSet::new();
    let mut referenced = BTreeSet::new();
    let mut covered = Vec::new();
    for case in &corpus.cases {
        assert!(ids.insert(&case.id), "duplicate case {}", case.id);
        assert!(!case.justification.is_empty());
        let facts = &corpus.profiles[&case.facts_profile];
        referenced.insert(case.facts_profile.clone());
        verify_case(&policy, &corpus, case).unwrap_or_else(|error| panic!("{}: {error}", case.id));
        covered.push(
            *policy
                .priority
                .iter()
                .find(|key| matches(**key, facts))
                .unwrap(),
        );
    }
    assert_eq!(
        referenced.len(),
        corpus.profiles.len(),
        "unreferenced profile"
    );
    for key in KEYS {
        assert!(covered.contains(&key), "uncovered rule {key:?}");
    }
}

fn verify_case(
    policy: &OutputPolicy,
    corpus: &OutputCaseCorpus,
    case: &OutputCase,
) -> Result<(), String> {
    let facts = corpus
        .profiles
        .get(&case.facts_profile)
        .ok_or("missing facts profile")?;
    let actual = evaluate(policy, facts)?;
    if actual != case.expected {
        return Err(format!(
            "{}: expected {:?}, policy gave {:?}",
            case.justification, case.expected, actual
        ));
    }
    Ok(())
}

#[test]
fn schemas_validate_policy_and_cases_and_reject_wrong_states() {
    let schemas = [
        (
            serde_json::to_value(schema_for!(OutputPolicy)).unwrap(),
            toml_value(POLICY).unwrap(),
        ),
        (
            serde_json::to_value(schema_for!(OutputCaseCorpus)).unwrap(),
            serde_json::from_str(CASES).unwrap(),
        ),
    ];
    for (schema, instance) in schemas {
        let validator = jsonschema::draft202012::options().build(&schema).unwrap();
        assert!(validator.is_valid(&instance));
        let mut invalid = instance.clone();
        invalid["api_version"] = json!(2);
        assert!(!validator.is_valid(&invalid));
        invalid = instance;
        invalid["invented_semantics"] = json!(true);
        assert!(!validator.is_valid(&invalid));
    }
    let schema = serde_json::to_value(schema_for!(OutputDirective)).unwrap();
    let validator = jsonschema::draft202012::options().build(&schema).unwrap();
    let mut directive = serde_json::to_value(&corpus().cases[0].expected).unwrap();
    directive["progress"] = json!("stdout");
    assert!(!validator.is_valid(&directive));
    assert!(serde_json::from_value::<OutputDirective>(directive).is_err());
}

#[test]
fn policy_lint_rejects_missing_duplicate_and_unsafe_rules() {
    let original = policy();
    let mut changed = original.clone();
    changed.rules.pop();
    assert!(validate_policy(&changed).is_err());
    changed = original.clone();
    changed.rules.push(changed.rules[0].clone());
    assert!(validate_policy(&changed).is_err());
    changed = original.clone();
    changed.priority[0] = OutputRuleKey::Normal;
    assert!(validate_policy(&changed).is_err());
    changed = original.clone();
    changed.default_mode = OutputMode::Json;
    assert!(validate_policy(&changed).is_err());
    changed = original.clone();
    changed
        .rules
        .iter_mut()
        .find(|rule| rule.key == OutputRuleKey::StdoutFailedAfterPrefix)
        .unwrap()
        .final_envelope = FinalEnvelopePolicy::ByMode;
    assert!(validate_policy(&changed).is_err());
    changed = original;
    changed
        .rules
        .iter_mut()
        .find(|rule| rule.key == OutputRuleKey::Killed)
        .unwrap()
        .dispatch = OutputDispatchPolicy::OriginalAuthorizationRequired;
    assert!(validate_policy(&changed).is_err());
    assert!(toml_value("api_version = 1\napi_version = 1\n").is_err());
    assert!(toml_value("[broken").is_err());
    let mut value = toml_value(POLICY).unwrap();
    value["quiet"] = json!("discard_errors");
    assert!(serde_json::from_value::<OutputPolicy>(value).is_err());
}

#[test]
fn mutations_cannot_rewrite_effects_or_advance_a_partial_event_cursor() {
    let policy = policy();
    let corpus = corpus();
    let facts = &corpus.profiles["stream_partial"];
    let mut changed_case = corpus
        .cases
        .iter()
        .find(|case| case.facts_profile == "stream_partial")
        .unwrap()
        .clone();
    changed_case.expected.recovery_cursor = facts.incomplete_event_cursor.clone();
    assert!(
        verify_case(&policy, &corpus, &changed_case).is_err(),
        "partial event cursor is not acknowledged"
    );
    let original = corpus
        .cases
        .iter()
        .find(|case| case.facts_profile == "partial_unknown")
        .unwrap();
    changed_case = original.clone();
    changed_case.expected.effect_status = EffectStatus::None;
    assert!(verify_case(&policy, &corpus, &changed_case).is_err());
    changed_case = original.clone();
    changed_case.expected.exit = OutputExitExpectation::Assessed { code: 1 };
    assert!(verify_case(&policy, &corpus, &changed_case).is_err());
    let mut invalid = corpus.profiles["json_success"].clone();
    invalid.incomplete_event_cursor = Some(OpaqueId("cursor_3".into()));
    assert!(evaluate(&policy, &invalid).is_err());
    invalid = corpus.profiles["parse_json"].clone();
    invalid.effect_status = EffectStatus::Complete;
    assert!(evaluate(&policy, &invalid).is_err());
}

#[test]
fn sink_failure_preserves_all_existing_assessments_and_effect_knowledge() {
    let policy = policy();
    let mut facts = corpus().profiles["partial_complete"].clone();
    for effect in [
        EffectStatus::None,
        EffectStatus::NotStarted,
        EffectStatus::Partial,
        EffectStatus::Complete,
        EffectStatus::Unknown,
    ] {
        for exit in 0..=8 {
            facts.effect_status = effect;
            facts.assessed_exit = exit;
            let directive = evaluate(&policy, &facts).unwrap();
            assert_eq!(directive.effect_status, effect);
            assert_eq!(
                directive.exit,
                OutputExitExpectation::Assessed {
                    code: if exit == 0 { 1 } else { exit }
                }
            );
            assert_eq!(directive.final_envelope, EnvelopeDisposition::NeverAppend);
            assert_eq!(directive.dispatch, OutputDispatchPolicy::NoRedispatch);
        }
    }
}

#[test]
fn termination_cannot_turn_partial_output_into_an_effect_receipt() {
    let policy = policy();
    let mut facts = corpus().profiles["interrupted_unknown"].clone();
    for termination in [
        OutputTermination::Interrupted,
        OutputTermination::Killed,
        OutputTermination::OutOfMemory,
    ] {
        for stdout in [
            StdoutState::Available,
            StdoutState::FailedBeforeWrite,
            StdoutState::FailedAfterPrefix,
        ] {
            facts.termination = termination;
            facts.stdout = stdout;
            let directive = evaluate(&policy, &facts).unwrap();
            assert_eq!(directive.final_envelope, EnvelopeDisposition::NotGuaranteed);
            assert_eq!(directive.exit, OutputExitExpectation::HostDefined);
            assert_eq!(directive.effect_status, EffectStatus::Unknown);
            assert_eq!(directive.dispatch, OutputDispatchPolicy::NoRedispatch);
        }
    }
}

// These are independent byte samples interpreted by a test consumer. They do
// not exercise or stand in for an implemented migra renderer or output sink.
fn consume_json_document(bytes: &[u8]) -> Result<Value, String> {
    if !bytes.ends_with(b"\n") {
        return Err("missing final LF".into());
    }
    std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
    serde_json::from_slice(bytes).map_err(|error| error.to_string())
}

fn consume_jsonl_values(bytes: &[u8]) -> Result<Vec<Value>, String> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.ends_with(b"\n") {
        return Err("truncated line".into());
    }
    std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
    bytes[..bytes.len() - 1]
        .split(|byte| *byte == b'\n')
        .map(|line| serde_json::from_slice(line).map_err(|error| error.to_string()))
        .collect()
}

#[test]
fn consumer_framing_rejects_extra_documents_progress_and_truncated_lines() {
    // Ordinary JSON permits formatted content inside its single document.
    assert!(consume_json_document(b"{\n  \"data\": null\n}\n").is_ok());
    assert!(consume_json_document(b"{\"data\":null}\n").is_ok());
    for bytes in [
        b"{}".as_slice(),
        b"{}\n{}\n",
        b"working...\n{}\n",
        b"\x1b[32m{}\x1b[0m\n",
        b"{\"data\":\n",
        b"\xff\n",
    ] {
        assert!(
            consume_json_document(bytes).is_err(),
            "invalid document sample {bytes:?}"
        );
    }
    // Values below are framing samples, not newly specified RunEvent shapes.
    assert_eq!(consume_jsonl_values(b"{}\n{}\n").unwrap().len(), 2);
    assert!(consume_jsonl_values(b"").unwrap().is_empty());
    for bytes in [
        b"{}\n{".as_slice(),
        b"{} {}\n",
        b"{}\n\n",
        b"working...\n",
        b"{\n}\n",
    ] {
        assert!(
            consume_jsonl_values(bytes).is_err(),
            "invalid JSONL sample {bytes:?}"
        );
    }
}
