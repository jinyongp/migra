use super::*;
use serde_json::{Value, json as value};
const MEANING: &str = "migra/project_request_meaning/1/jcs-rfc8785-v1";
const COVERAGE: &str = "migra/coverage/1/jcs-rfc8785-v1";
fn codec() -> ProjectRequestCodec {
    ProjectRequestCodec::new(
        StandardScalars.name(MEANING.into()).unwrap(),
        StandardScalars.name(COVERAGE.into()).unwrap(),
    )
}
fn budget() -> raw::ValueBudget {
    raw::ValueBudget {
        nodes: 1000,
        max_depth: 64,
        string_bytes: 65536,
    }
}
fn reference(kind: &str) -> Value {
    value!({"kind":kind,"format_revision":1,"digest":w::codec::sha256(b"fixture"),"byte_length":"7"})
}
fn targets_source() -> Value {
    let files = value!([{"path":"targets.toml","role":"document","bytes":"eA==","digest":w::codec::sha256(b"x")}]);
    let digest = w::codec::canonical_json(
        "migra/source_closure/1/jcs-rfc8785-v1",
        &value!({"files":files,"entry":"targets.toml"}),
    )
    .unwrap()
    .digest;
    value!({"files":files,"entry":"targets.toml","source_digest":digest,"source_revision":"targets-original"})
}
fn workflow(kind: &str) -> Value {
    match kind {
        "build" => {
            value!({"kind":"build","draft_id":"draft-original","draft_revision":"draft-7","graph_id":"graph-original"})
        }
        "plan" => {
            value!({"kind":"plan","intent":{"kind":"revert","change_id":"change-original"},"selection":{"kind":"explicit_set","targets_document":targets_source()}})
        }
        "source_write" => {
            value!({"kind":"source_write","root_locator":"root-original","expected_revision":"source-7"})
        }
        _ => value!({"kind":"management","command_id":"env.create"}),
    }
}
fn document(workflow: Value, state: Value) -> d::ProjectRequestRecord {
    serde_json::from_value(value!({"kind":"migra.project_request","format_version":1,
        "request_id":"request-original","meaning_digest":w::codec::sha256(b"meaning-original"),"workflow":workflow,"state":state})).unwrap()
}
fn core_plan() -> Value {
    value!({"plan":reference("migra.plan"),"candidate":reference("migra.candidate"),"intent":{"kind":"revert","change_id":"change-original"},
        "bindings":[],"plan_inputs":[],"semantic_secrets":[],"conditions":[],"guard_contracts":[],"policy":reference("migra.data"),
        "execution":reference("migra.data"),"obligations":[],"retention":[]})
}
fn build_receipt() -> Value {
    value!({"request_id":"request-original","meaning_digest":w::codec::sha256(b"meaning-original"),
        "draft_id":"draft-original","draft_revision":"draft-7","snapshot":w::codec::sha256(b"snapshot"),
        "candidate":reference("migra.candidate"),"compile_attempt":"attempt-original","receipt":reference("migra.data")})
}
fn plan_receipt() -> Value {
    value!({"request_id":"request-original","meaning_digest":w::codec::sha256(b"meaning-original"),"plan":reference("migra.plan"),
        "core":core_plan(),"observation_refs":[reference("migra.data")],"receipt":reference("migra.data")})
}
fn completed(result: Value) -> Value {
    value!({"kind":"completed","result":result,"observed_at":"2026-11-04T00:00:00Z"})
}
#[test]
fn every_workflow_state_and_completed_result_restores_original_ids_and_exact_wire_fields() {
    let codec = codec();
    let mut records = vec![];
    for kind in ["build", "plan", "source_write", "management"] {
        for state in ["prepared", "running"] {
            records.push(document(workflow(kind), value!({"kind":state,"operation_id":"operation-original", "closure":reference("migra.data"),"compile_attempt":"attempt-original"})));
        }
    }
    records.push(document(
        workflow("build"),
        completed(value!({"kind":"build","receipt":build_receipt()})),
    ));
    records.push(document(
        workflow("plan"),
        completed(value!({"kind":"plan","receipt":plan_receipt()})),
    ));
    records.push(document(
        workflow("plan"),
        completed(value!({"kind":"plan_set","index":reference("migra.plan_set")})),
    ));
    for kind in ["source_write", "management"] {
        records.push(document(
            workflow(kind),
            completed(value!({"kind":kind,"result":reference("migra.data")})),
        ));
    }
    records.push(document(workflow("build"), value!({"kind":"unknown","operation_id":"operation-original","compile_attempt":"attempt-original",
        "evidence":[{"artifact":reference("migra.data"),"subject":"original/coverage","coverage_digest":w::codec::sha256(b"coverage")}],"reconcile":reference("migra.data")})));
    for record in records {
        let restored = codec
            .decode(
                &record,
                &mut budget(),
                &mut |records: &[w::CommandDiagnostic]| {
                    assert!(records.is_empty());
                    Ok(vec![])
                },
            )
            .unwrap();
        assert_eq!(restored.request_id.as_str(), "request-original");
        assert_eq!(restored.meaning_digest.domain().as_str(), MEANING);
        assert_eq!(
            codec
                .encode(&restored, &|records| {
                    assert!(records.is_empty());
                    Ok(vec![])
                })
                .unwrap(),
            record
        );
    }
}
#[test]
fn completed_results_cannot_change_request_meaning_workflow_draft_or_plan_identity() {
    let codec = codec();
    for field in ["request_id", "meaning_digest", "draft_id", "draft_revision"] {
        let mut receipt = build_receipt();
        receipt[field] = if field == "meaning_digest" {
            value!(w::codec::sha256(b"different"))
        } else {
            value!("different")
        };
        let record = document(
            workflow("build"),
            completed(value!({"kind":"build","receipt":receipt})),
        );
        assert!(
            codec
                .decode(&record, &mut budget(), &mut |_| Ok(vec![]))
                .is_err(),
            "accepted {field}"
        );
    }
    let wrong_workflow = document(
        workflow("management"),
        completed(value!({"kind":"build","receipt":build_receipt()})),
    );
    assert!(
        codec
            .decode(&wrong_workflow, &mut budget(), &mut |_| Ok(vec![]))
            .is_err()
    );
    let mut receipt = plan_receipt();
    receipt["core"]["plan"] = reference("migra.data");
    let wrong_plan = document(
        workflow("plan"),
        completed(value!({"kind":"plan","receipt":receipt})),
    );
    assert!(
        codec
            .decode(&wrong_plan, &mut budget(), &mut |_| Ok(vec![]))
            .is_err()
    );
    let mut receipt = plan_receipt();
    receipt["core"]["intent"]["change_id"] = value!("different-change");
    let wrong_intent = document(
        workflow("plan"),
        completed(value!({"kind":"plan","receipt":receipt})),
    );
    assert!(
        codec
            .decode(&wrong_intent, &mut budget(), &mut |_| Ok(vec![]))
            .is_err()
    );
}
#[test]
fn domains_and_budgets_are_explicit_and_unsupported_record_versions_do_not_fall_back() {
    let codec = codec();
    let mut record = document(
        workflow("management"),
        value!({"kind":"prepared","operation_id":"original","closure":reference("migra.data")}),
    );
    let restored = codec
        .decode(&record, &mut budget(), &mut |_| Ok(vec![]))
        .unwrap();
    let other = ProjectRequestCodec::new(
        StandardScalars
            .name("migra/other_meaning/1/jcs-rfc8785-v1".into())
            .unwrap(),
        StandardScalars.name(COVERAGE.into()).unwrap(),
    );
    assert!(other.encode(&restored, &|_| Ok(vec![])).is_err());
    assert_eq!(
        codec
            .decode(
                &record,
                &mut raw::ValueBudget {
                    nodes: 0,
                    ..budget()
                },
                &mut |_| Ok(vec![])
            )
            .err()
            .unwrap()
            .code,
        w::commands::CodecErrorCode::ResourceLimit
    );
    assert_eq!(
        codec
            .decode(
                &record,
                &mut raw::ValueBudget {
                    string_bytes: 0,
                    ..budget()
                },
                &mut |_| Ok(vec![])
            )
            .err()
            .unwrap()
            .code,
        w::commands::CodecErrorCode::ResourceLimit
    );
    record.format_version = 2;
    assert_eq!(
        codec
            .decode(&record, &mut budget(), &mut |_| Ok(vec![]))
            .err()
            .unwrap()
            .code,
        w::commands::CodecErrorCode::UnsupportedContract
    );
}
#[test]
fn rejected_records_keep_original_wire_diagnostics_without_republication_or_erasure() {
    use w::diagnostics::*;
    let catalog = DiagnosticCatalog::builtin().unwrap();
    let issued = catalog
        .codec_error(
            w::codec::CodecFailure {
                code: w::commands::CodecErrorCode::InvalidValue,
                field: Some("/body/name".into()),
                schema: None,
                line: 0,
                column: 0,
            },
            CodecDiagnosticSubject::UserRequest,
            w::Phase::BeforeDispatch,
            catalog.input_facts(
                w::OpaqueId("original-invocation".into()),
                w::Program::Migra,
                vec!["env".into(), "create".into()],
            ),
        )
        .unwrap()
        .diagnostics;
    let record = document(
        workflow("management"),
        value!({"kind":"rejected","error":{"code":"invalid_input","diagnostics":issued,"retry":"after_input","phase":"before_dispatch"}}),
    );
    let mut retained = vec![];
    let restored = codec()
        .decode(
            &record,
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
                        redacted_details: Default::default(),
                    })
                    .collect())
            },
        )
        .unwrap();
    assert_eq!(
        codec()
            .encode(&restored, &|_| Ok(retained.clone()))
            .unwrap(),
        record
    );
    assert!(
        codec()
            .decode(&record, &mut budget(), &mut |_| Ok(vec![]))
            .is_err()
    );
    assert!(codec().encode(&restored, &|_| Ok(vec![])).is_err());
}
