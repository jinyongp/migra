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
