#![cfg(feature = "schema")]

#[path = "support/catalog.rs"]
mod catalog_support;

use migra_contracts::catalog::{ContextSlot, EvidenceSlot};
use migra_contracts::*;
use serde_json::{Value, json};

// This verifies a composed transport sample; it is not a runtime projector.
// Original-operation RequestLink identifiers are deliberately not compared to
// the querying invocation's request_id. They name different responsibilities.
fn validate_invocation(value: &Value, program: Program) -> Result<(), String> {
    let schema = serde_json::to_value(schemars::schema_for!(ResultEnvelope<Value>)).unwrap();
    jsonschema::validate(&schema, value).map_err(|error| error.to_string())?;
    let result: ResultEnvelope<Value> = serde_json::from_value(value.clone()).unwrap();
    let catalog = catalog_support::load_catalog()?;
    for diagnostic in &result.diagnostics {
        catalog_support::validate_diagnostic(&catalog, diagnostic)?;
        let facts = diagnostic
            .facts
            .as_ref()
            .ok_or("diagnostic facts missing")?;
        match facts.context_slots.get(&ContextSlot::Invocation) {
            Some(ContextSlotValue::Observed { value }) if matches!(value.as_ref(), ContextObservedValue::Identity { namespace: ContextSlot::Invocation, value } if value == &result.invocation_id) =>
                {}
            _ => return Err("diagnostic belongs to a different invocation".into()),
        }
        match facts.context_slots.get(&ContextSlot::Command) {
            Some(ContextSlotValue::Observed { value }) if matches!(value.as_ref(), ContextObservedValue::Command { program: actual, path } if *actual == program && path == &result.command) =>
                {}
            _ => return Err("diagnostic command/program differs from its invocation".into()),
        }
    }
    Ok(())
}

fn rejected_input() -> Value {
    let catalog = catalog_support::load_catalog().unwrap();
    let spec = &catalog.diagnostics["migra.input.invalid"];
    let mut context = serde_json::Map::new();
    for slot in &catalog.source.contexts[&spec.rules.context].slots {
        let key = serde_json::to_value(slot)
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned();
        context.insert(key, json!({"availability":"not_created"}));
    }
    for (key, value) in [
        (
            "invocation",
            json!({"kind":"identity","namespace":"invocation","value":"invocation_1"}),
        ),
        (
            "command",
            json!({"kind":"command","program":"migra","path":["init"]}),
        ),
        ("phase", json!({"kind":"phase","value":"before_dispatch"})),
        (
            "responsibility_scope",
            json!({"kind":"scope","value":{"kind":"invocation"}}),
        ),
    ] {
        context.insert(key.into(), json!({"availability":"observed","value":value}));
    }
    let evidence: std::collections::BTreeMap<EvidenceSlot, EvidenceSlotValue> =
        catalog.source.evidence[&spec.rules.evidence]
            .slots
            .iter()
            .map(|slot| (*slot, EvidenceSlotValue::NotObserved))
            .collect();
    json!({
        "api_version":1,"command":["init"],"invocation_id":"invocation_1","request_id":null,
        "outcome":"rejected","effect_status":"none","condition_status":"not_checked","data":null,
        "diagnostics":[{
            "code":"migra.input.invalid","severity":"error","message":"Input does not satisfy contract migra.project.",
            "parameters":{"contract":{"kind":"text_safe","value":"migra.project"}},
            "path":{"kind":"none"},"related":[],"redacted_details":{},"scope":{"kind":"invocation"},"retry":"after_input",
            "error":{"category":"input","phase":"before_dispatch"},
            "facts":{
                "origin":{"kind":"builtin","component":"migra-contracts"},"responsibility":{"kind":"invocation"},
                "dispatch":{"kind":"not_applicable"},"effect":{"kind":"none"},"condition":{"kind":"not_checked"},
                "context_slots":context,"evidence_slots":evidence,"evidence_refs":[],"missing_facts":[]
            }
        }],"next_actions":[]
    })
}

#[test]
fn valid_shapes_cannot_hide_cross_invocation_or_cross_program_diagnostics() {
    let sample = rejected_input();
    validate_invocation(&sample, Program::Migra).unwrap();
    for (pointer, replacement) in [
        ("/invocation_id", json!("another_invocation")),
        ("/command", json!(["plan", "build"])),
        (
            "/diagnostics/0/facts/context_slots/command/value/program",
            json!("migra-install"),
        ),
    ] {
        let mut invalid = sample.clone();
        *invalid.pointer_mut(pointer).unwrap() = replacement;
        assert!(
            validate_invocation(&invalid, Program::Migra).is_err(),
            "cross-context mutant {pointer}"
        );
    }
}
