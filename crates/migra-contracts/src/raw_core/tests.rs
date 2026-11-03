use super::*;
#[test]
fn raw_scalars_require_canonical_numbers_hex_and_explicit_digest_domains() {
    for value in ["", "00", "+1", " 1", "18446744073709551616"] {
        assert_eq!(
            unsigned(&w::UInt64Decimal(value.into())).unwrap_err().code,
            CodecErrorCode::InvalidValue
        );
    }
    assert_eq!(
        unsigned(&w::UInt64Decimal(u64::MAX.to_string())).unwrap(),
        u64::MAX
    );
    let input = w::Digest(format!("sha256:{}", "ab".repeat(32)));
    let first = digest(&input, "migra/first/1/jcs-rfc8785-v1").unwrap();
    let second = digest(&input, "migra/second/1/jcs-rfc8785-v1").unwrap();
    assert_eq!(first.bytes(), &[0xab; 32]);
    assert_ne!(first, second);
    assert!(digest(&w::Digest(input.0.to_uppercase()), "domain").is_err());
    assert!(identity::<c::identity::Run>(&w::OpaqueId("".into())).is_err());
}
fn budget() -> ValueBudget {
    ValueBudget {
        nodes: 64,
        max_depth: 8,
        string_bytes: 1024,
    }
}
#[test]
fn literal_discriminator_objects_remain_data_and_never_turn_into_expression_null() {
    let json = serde_json::json!({"kind":"null","name":"서울","list":[true,42]});
    let wire: d::PublicValue = serde_json::from_value(json.clone()).unwrap();
    let native = public_value(&wire, &mut budget()).unwrap();
    assert!(matches!(native, c::PublicValue::Object(_)));
    assert_eq!(semantic_json::public_value(&native), json);
}
#[test]
fn value_limits_count_utf8_key_bytes_nodes_and_recursive_depth() {
    let wire = d::PublicValue::Map([("키".into(), d::PublicValue::String("값".into()))].into());
    assert!(
        public_value(
            &wire,
            &mut ValueBudget {
                nodes: 2,
                max_depth: 1,
                string_bytes: 6
            }
        )
        .is_ok()
    );
    assert!(
        public_value(
            &wire,
            &mut ValueBudget {
                nodes: 2,
                max_depth: 1,
                string_bytes: 5
            }
        )
        .is_err()
    );
    assert!(
        public_value(
            &wire,
            &mut ValueBudget {
                nodes: 1,
                max_depth: 1,
                string_bytes: 6
            }
        )
        .is_err()
    );
    assert!(
        public_value(
            &wire,
            &mut ValueBudget {
                nodes: 2,
                max_depth: 0,
                string_bytes: 6
            }
        )
        .is_err()
    );
}

#[test]
fn references_and_explicit_null_preserve_kind_without_resolving_or_reading_anything() {
    assert_eq!(
        expression(&d::ValueExpr::Null {}, &mut budget()).unwrap(),
        c::ValueExpr::Null
    );
    let input = d::ValueExpr::Input {
        name: d::Name("caller_value".into()),
        pointer: Some(d::Pointer("/a~1b".into())),
    };
    let c::ValueExpr::Input { name, pointer } = expression(&input, &mut budget()).unwrap() else {
        panic!("wrong value kind")
    };
    assert_eq!(name.as_str(), "caller_value");
    assert_eq!(pointer.unwrap().as_str(), "/a~1b");
    let secret = expression(
        &d::ValueExpr::Secret {
            name: d::Name("credential_slot".into()),
        },
        &mut budget(),
    )
    .unwrap();
    assert!(matches!(secret, c::ValueExpr::Secret { .. }));
    let output = d::ValueExpr::StepOutput {
        step: d::StepPath(vec![d::Name("batch".into()), d::Name("fetch".into())]),
        pointer: d::Pointer("/key".into()),
    };
    assert!(matches!(
        expression(&output, &mut budget()).unwrap(),
        c::ValueExpr::StepOutput { .. }
    ));
    assert!(
        expression(
            &output,
            &mut ValueBudget {
                nodes: 2,
                max_depth: 8,
                string_bytes: 1024
            }
        )
        .is_err()
    );
    let invalid = d::ValueExpr::Input {
        name: d::Name("x".into()),
        pointer: Some(d::Pointer("/~invalid".into())),
    };
    assert_eq!(
        expression(&invalid, &mut budget()).unwrap_err().code,
        CodecErrorCode::InvalidValue
    );
    assert_eq!(
        expression(
            &output,
            &mut ValueBudget {
                nodes: 0,
                max_depth: 8,
                string_bytes: 1024
            }
        )
        .unwrap_err()
        .code,
        CodecErrorCode::ResourceLimit
    );
}

fn execution_fixture() -> serde_json::Value {
    use serde_json::json;
    let schema =
        json!({"id":"test.payload","revision":1,"digest":format!("sha256:{}", "1".repeat(64))});
    let artifact = json!({"kind":"migra.test_asset","format_revision":1,
        "digest":format!("sha256:{}", "2".repeat(64)),"byte_length":"1"});
    let payload = json!({"schema":schema,"template":artifact,"bindings":{}});
    let coverage = json!({"selection":{"type":"object","version":1,"schema":schema,"value":artifact},
        "mode":"declared_subset","required_facets":["rows"]});
    let operation = json!({"type":"test.write","version":1,"schema":schema,"resource":"db",
        "payload":payload,"effects":[{"resource":"db","access":"write",
            "selection":{"kind":"opaque","reason":"provider SQL","upper_bound":coverage["selection"]}}],
        "transaction":"required","completion":"effect_receipt","recovery":{"kind":"none"},
        "required_capabilities":["transactions"]});
    let assertion = json!({"kind":"assert","header":{"id":"verify","needs":["write"]},
        "probe":operation,"expect":{"kind":"typed","type":{"schema":schema,"pointer":""},"predicate":payload},
        "coverage":coverage,"on_unknown":"block"});
    let atomic = json!({"kind":"atomic","header":{"id":"tx","needs":[]},"resource":"db",
        "bindings":{"value":{"kind":"null"}},
        "steps":[{"kind":"invoke","header":{"id":"write","needs":[]},"operation":operation},assertion],
        "outputs":{"result":{"source":{"kind":"step_output","step":["write"],"pointer":"/result"},
            "contract":{"type":{"schema":schema,"pointer":""},"sensitivity":"protected","required_for_completion":true}}}});
    json!({"kind":"batch","header":{"id":"backfill","needs":[]},"bindings":{},
        "item_input":"item","iterator":payload,"identity":{"stable_key":"/id",
            "key_type":{"schema":schema,"pointer":""},"source_version":{"kind":"input","name":"source_version"},
            "source_set_policy":payload},"body":[atomic],
        "checkpoint":{"codec":schema,"effect_atomicity":"recoverable_separate",
            "recovery":{"kind":"transaction_receipt","receipt_schema":schema}},
        "termination":{"predicate":payload,"required_coverage":coverage},
        "budget":{"batch_size":"100","concurrency":"2","execution":{"limits":{"rows":"500"}}}})
}
fn execution_budget() -> ValueBudget {
    ValueBudget {
        nodes: 512,
        max_depth: 16,
        string_bytes: 16384,
    }
}
#[test]
fn batch_atomic_assertions_outputs_and_recovery_survive_raw_admission() {
    let wire: d::Step = serde_json::from_value(execution_fixture()).unwrap();
    let native = step(&wire, &mut execution_budget()).unwrap();
    let c::Step::Batch(batch) = &native else {
        panic!("batch lost")
    };
    assert_eq!(batch.budget.batch_size, 100);
    assert_eq!(
        batch
            .budget
            .execution
            .limits
            .values()
            .copied()
            .collect::<Vec<_>>(),
        vec![500]
    );
    assert_eq!(
        batch.checkpoint.effect_atomicity,
        c::CheckpointAtomicity::RecoverableSeparate
    );
    let c::BatchChild::Atomic(atomic) = &batch.body[0] else {
        panic!("atomic lost")
    };
    assert_eq!(atomic.bindings.values().next(), Some(&c::ValueExpr::Null));
    assert!(
        matches!(&atomic.steps[1], c::AtomicChild::Assert(value) if value.on_unknown == c::UnknownConditionPolicy::Block)
    );
    assert_eq!(
        atomic.outputs.values().next().unwrap().contract.sensitivity,
        c::Sensitivity::Protected
    );
    let recipe = c::RecipeIr {
        kind: c::RecipeKind::MigraIr,
        ir_version: StandardScalars.positive_int(1).unwrap(),
        context: c::CandidateContext::Graph {
            project_id: identity(&w::OpaqueId("project".into())).unwrap(),
            graph_id: identity(&w::OpaqueId("graph".into())).unwrap(),
        },
        change_id: identity(&w::OpaqueId("change".into())).unwrap(),
        resources: vec![],
        inputs: vec![],
        secrets: vec![],
        steps: vec![native],
        obligations: vec![],
        reverse: vec![],
    };
    assert_eq!(semantic_json::recipe(&recipe).unwrap().steps, vec![wire]);
}
#[test]
fn execution_admission_rejects_duplicates_zero_batches_and_exhaustion_with_exact_codes() {
    let fixture = execution_fixture();
    for path in ["/budget/batch_size", "/budget/concurrency"] {
        let mut value = fixture.clone();
        *value.pointer_mut(path).unwrap() = serde_json::json!("0");
        let wire = serde_json::from_value(value).unwrap();
        assert_eq!(
            step(&wire, &mut execution_budget()).unwrap_err().code,
            CodecErrorCode::InvalidValue
        );
    }
    let mut value = fixture.clone();
    value["body"][0]["steps"][0]["operation"]["required_capabilities"] =
        serde_json::json!(["same", "same"]);
    assert_eq!(
        step(
            &serde_json::from_value(value).unwrap(),
            &mut execution_budget()
        )
        .unwrap_err()
        .code,
        CodecErrorCode::InvalidValue
    );
    let wire = serde_json::from_value(fixture).unwrap();
    let mut limited = execution_budget();
    limited.nodes = 2;
    assert_eq!(
        step(&wire, &mut limited).unwrap_err().code,
        CodecErrorCode::ResourceLimit
    );
}
#[test]
fn recovery_modes_never_collapse_into_automatic_retry_authority() {
    use serde_json::json;
    let fixture = execution_fixture();
    let mut value = fixture["body"][0]["steps"][0]["operation"].clone();
    let payload = value["payload"].clone();
    let schema = value["schema"].clone();
    for recovery in [
        json!({"kind":"none"}),
        json!({"kind":"transaction_receipt","receipt_schema":schema}),
        json!({"kind":"provider_idempotency","key_input":{"kind":"input","name":"key"},"validity":"1000","lookup":payload}),
        json!({"kind":"effect_probe","probe":payload,"coverage":fixture["termination"]["required_coverage"]}),
        json!({"kind":"resumable_executor","checkpoint_schema":schema,"protocol":payload}),
    ] {
        value["recovery"] = recovery;
        let wire: d::Operation = serde_json::from_value(value.clone()).unwrap();
        let native = operation(&wire, &mut execution_budget()).unwrap();
        assert!(match (&wire.recovery, native.recovery) {
            (d::RecoveryContract::None {}, c::RecoveryContract::None)
            | (
                d::RecoveryContract::TransactionReceipt { .. },
                c::RecoveryContract::TransactionReceipt { .. },
            )
            | (d::RecoveryContract::EffectProbe { .. }, c::RecoveryContract::EffectProbe { .. })
            | (
                d::RecoveryContract::ResumableExecutor { .. },
                c::RecoveryContract::ResumableExecutor { .. },
            ) => true,
            (
                d::RecoveryContract::ProviderIdempotency { .. },
                c::RecoveryContract::ProviderIdempotency { validity, .. },
            ) => validity.0 == 1000,
            _ => false,
        });
    }
}
