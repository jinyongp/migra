use super::*;
use serde_json::{Value, json};
fn budget() -> ValueBudget {
    ValueBudget {
        nodes: 1000,
        max_depth: 64,
        string_bytes: 16384,
    }
}
fn reference(kind: &str) -> Value {
    json!({"kind":kind,"format_revision":1,"digest":w::codec::sha256(b"fixture"),"byte_length":"7"})
}
fn schema_ref() -> Value {
    json!({"id":"fixture.schema","revision":1,"digest":w::codec::sha256(b"schema")})
}
fn profile() -> Value {
    json!({"adapter_id":"adapter","descriptor":reference("migra.adapter"),
    "profile_id":"profile","runtime_manifest":reference("migra.data")})
}
fn selector() -> Value {
    json!({"type":"postgresql.objects","version":1,"schema":schema_ref(),"value":reference("migra.data")})
}
fn fixture() -> d::BoundPlanCore {
    serde_json::from_value(json!({
        "plan":reference("migra.plan"),"candidate":reference("migra.candidate"),
        "intent":{"kind":"revert","change_id":"change-original"},
        "bindings":[{"resource":"数据库/DB-1","identity":{"kind":"storage","authority":reference("migra.data"),"namespace":"tenant/Α","revision":"original"},
            "binding_ref":reference("migra.binding_record"),"binding_revision":"binding-7","selector":selector(),"profile":profile()}],
        "plan_inputs":[{"name":"optional","type":{"schema":schema_ref(),"pointer":""},"value":{"kind":"null"}}],
        "semantic_secrets":[{"name":"semantic-key","provider":"provider","version":"version/7","protected_ref":reference("migra.data"),"type":{"schema":schema_ref(),"pointer":""}}],
        "conditions":[{"id":"predicate","condition":{"kind":"not_checked","reason":"not-observed"}}],
        "guard_contracts":[reference("migra.data")],"policy":reference("migra.data"),"execution":reference("migra.data"),
        "obligations":[{"id":"obligation-original","revision":"7","completion":"effect_receipt","step":["first"],
            "coverage":{"selection":selector(),"mode":"whole_object","required_facets":["tables"]},"required_evidence_schema":schema_ref()}],
        "recovery_link":{"run_id":"run-original","expected_revision":"run-7"},"retention":[reference("migra.source")]
    })).unwrap()
}
#[test]
fn raw_plan_restoration_preserves_refs_null_inputs_secret_descriptors_and_original_recovery_identity()
 {
    let original = fixture();
    let decoded = bound_plan(
        &original,
        &mut budget(),
        &mut |_: &[w::CommandDiagnostic]| -> Result<c::Diagnostics> {
            panic!("not-checked is not a diagnostic observation")
        },
    )
    .unwrap();
    assert_eq!(
        decoded.recovery_link.as_ref().unwrap().run_id.as_str(),
        "run-original"
    );
    assert_eq!(decoded.semantic_secrets[0].version, "version/7");
    assert!(matches!(decoded.plan_inputs[0].value, c::ValueExpr::Null));
    let restored = semantic_json::bound_plan(&decoded, &|_| {
        panic!("not-checked has no issued diagnostic")
    })
    .unwrap();
    assert_eq!(restored, original);
    let mut duplicate = fixture();
    duplicate.bindings.push(duplicate.bindings[0].clone());
    assert!(bound_plan(&duplicate, &mut budget(), &mut |_| Ok(vec![])).is_err());
    let mut duplicate_input = fixture();
    duplicate_input
        .plan_inputs
        .push(duplicate_input.plan_inputs[0].clone());
    assert!(bound_plan(&duplicate_input, &mut budget(), &mut |_| Ok(vec![])).is_err());
    assert_eq!(
        bound_plan(
            &original,
            &mut ValueBudget {
                nodes: 0,
                ..budget()
            },
            &mut |_| Ok(vec![])
        )
        .err()
        .unwrap()
        .code,
        CodecErrorCode::ResourceLimit
    );
}
#[test]
fn satisfied_and_unsatisfied_evidence_preserve_stamp_coverage_and_profile_and_reject_invalid_stamps()
 {
    for kind in ["satisfied", "unsatisfied"] {
        let mut original = fixture();
        original.conditions[0].condition = serde_json::from_value(json!({"kind":kind,"evidence":[{
            "artifact":reference("migra.data"), "observed_at":"2026-11-04T07:30:00Z",
            "coverage":{"selection":selector(),"mode":"declared_subset","required_facets":["rows"]},"profile":profile()
        }]})).unwrap();
        let decoded = bound_plan(
            &original,
            &mut budget(),
            &mut |_: &[w::CommandDiagnostic]| -> Result<c::Diagnostics> {
                panic!("known evidence is not a diagnostic")
            },
        )
        .unwrap();
        assert_eq!(
            semantic_json::bound_plan(&decoded, &|_| Ok(vec![])).unwrap(),
            original
        );
        match &mut original.conditions[0].condition {
            d::Condition::Satisfied { evidence } | d::Condition::Unsatisfied { evidence } => {
                evidence[0].observed_at.0 = "2026-13-40T07:30:00Z".into()
            }
            _ => unreachable!(),
        }
        assert_eq!(
            bound_plan(&original, &mut budget(), &mut |_| Ok(vec![]))
                .err()
                .unwrap()
                .code,
            CodecErrorCode::InvalidValue
        );
    }
}
#[test]
fn all_binding_identity_namespaces_restore_without_becoming_target_authority() {
    for value in [
        json!({"kind":"database_graph","history":{"physical_target_id":"physical","target_incarnation":"incarnation","project_id":"project","scope_id":"scope","graph_id":"graph"},"scope_revision":"s7","graph_revision":"g9"}),
        json!({"kind":"database_scope","physical_target_id":"physical","incarnation":"incarnation","project_id":"project","scope_id":"scope","scope_revision":"s7","graphs":[{"graph_id":"graph","graph_revision":"g9"}]}),
        json!({"kind":"storage","authority":reference("migra.data"),"namespace":"任意/é","revision":"r1"}),
        json!({"kind":"resource","identity_schema":schema_ref(),"identity":reference("migra.data"),"authority":reference("migra.data"),"revision":"r1"}),
    ] {
        let mut plan = fixture();
        plan.bindings[0].identity = serde_json::from_value(value).unwrap();
        let mut exhausted = budget();
        exhausted.string_bytes = 0;
        assert_eq!(
            binding_identity(&plan.bindings[0].identity, &mut exhausted)
                .err()
                .unwrap()
                .code,
            CodecErrorCode::ResourceLimit
        );
        let decoded = bound_plan(&plan, &mut budget(), &mut |_| Ok(vec![])).unwrap();
        assert_eq!(
            semantic_json::bound_plan(&decoded, &|_| Ok(vec![])).unwrap(),
            plan
        );
    }
}
#[test]
fn unknown_conditions_require_a_preserving_importer_and_never_default_to_satisfied() {
    use w::diagnostics::*;
    let catalog = DiagnosticCatalog::builtin().unwrap();
    let issued = catalog
        .issue(DiagnosticEmission {
            code: w::DiagnosticCode("migra.input.invalid_command".into()),
            parameters: BTreeMap::new(),
            severity: w::Severity::Error,
            phase: w::Phase::BeforeDispatch,
            retry: w::Retry::AfterInput,
            facts: catalog.input_facts(
                w::OpaqueId("original-invocation".into()),
                w::Program::Migra,
                vec![],
            ),
            path: w::Location::None,
            related: vec![],
            observation: ObservationContext::OwnedContract,
        })
        .unwrap();
    let mut plan = fixture();
    plan.conditions[0].condition = d::Condition::Unknown {
        diagnostics: vec![issued.clone()],
        evidence: vec![],
    };
    let mut retained = vec![];
    let decoded = bound_plan(
        &plan,
        &mut budget(),
        &mut |records: &[w::CommandDiagnostic]| {
            retained.extend_from_slice(records);
            Ok(records
                .iter()
                .map(|record| c::Diagnostic {
                    code: StandardScalars.name(record.code.0.clone()).unwrap(),
                    severity: c::Severity::Error,
                    message: record.message.clone(),
                    path: c::Location::None,
                    related: vec![],
                    redacted_details: BTreeMap::new(),
                })
                .collect())
        },
    )
    .unwrap();
    assert_eq!(retained, [issued]);
    assert!(matches!(
        decoded.conditions[0].condition,
        c::Condition::Unknown { .. }
    ));
    assert_eq!(
        semantic_json::bound_plan(&decoded, &|_| Ok(retained.clone())).unwrap(),
        plan
    );
    assert!(bound_plan(&plan, &mut budget(), &mut |_| Ok(vec![])).is_err());
    let mut duplicate = plan;
    duplicate.conditions.push(duplicate.conditions[0].clone());
    assert!(
        bound_plan(&duplicate, &mut budget(), &mut |_| Ok(decoded
            .conditions
            .iter()
            .flat_map(|entry| match &entry.condition {
                c::Condition::Unknown { diagnostics, .. } => diagnostics.clone(),
                _ => vec![],
            })
            .collect()))
        .is_err()
    );
}
