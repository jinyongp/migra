use super::*;
use migra_contracts::{
    UInt64Decimal,
    commands::{CodecErrorCode, CodecLimits},
};
use serde_json::{Value, json};
fn limits() -> CodecLimits {
    CodecLimits {
        max_bytes: UInt64Decimal("1048576".into()),
        max_depth: 64,
        max_items: UInt64Decimal("65536".into()),
    }
}
fn sql_limits() -> sql::SqlBuildLimits {
    sql::SqlBuildLimits {
        statement_bytes: 65536,
        columns: 1600,
    }
}
fn table() -> Value {
    json!({"schema":"tenant/東京","name":"orders"})
}
fn index() -> Value {
    json!({"table":table(),"name":"orders_ix","keys":[{"column":"id","direction":"ascending","nulls":"last"}],"include":[],"unique":true,"nulls_not_distinct":false})
}
fn decode(class: PayloadClass, value: Value) -> Result<sql::GeneratedStatement, PayloadCause> {
    PayloadCodec.decode(
        class,
        &serde_json::to_vec(&value).unwrap(),
        limits(),
        sql_limits(),
    )
}
#[test]
fn fixed_payload_schemas_have_distinct_exact_domain_bound_references() {
    let transactional = PayloadClass::Transactional.schema().unwrap();
    let concurrent = PayloadClass::Concurrent.schema().unwrap();
    assert_eq!(
        transactional.id.as_str(),
        "postgresql.schema.transactional.payload"
    );
    assert_eq!(
        concurrent.id.as_str(),
        "postgresql.schema.concurrent.payload"
    );
    assert_eq!(
        transactional.digest.domain().as_str(),
        "migra/schema/1/jcs-rfc8785-v1"
    );
    assert_ne!(transactional.digest, concurrent.digest);
    assert_eq!(PayloadClass::Transactional.key().semantic_revision.get(), 1);
}
#[test]
fn typed_payloads_lower_all_supported_schema_shapes_without_raw_sql() {
    let commands = [
        json!({"kind":"create_schema","name":"tenant/東京"}),
        json!({"kind":"create_table","table":table(),"columns":[{"name":"id","scalar":"int64","nullable":false}]}),
        json!({"kind":"add_nullable_column","table":table(),"name":"payload","scalar":"jsonb"}),
        json!({"kind":"add_constraint","table":table(),"name":"pk","definition":{"kind":"primary_key","columns":["id"],"deferral":"immediate"}}),
        json!({"kind":"add_constraint","table":table(),"name":"unique_id","definition":{"kind":"unique","columns":["id"],"nulls_not_distinct":true,"deferral":"deferrable_immediate"}}),
        json!({"kind":"add_constraint","table":table(),"name":"fk","definition":{"kind":"foreign_key","columns":["id"],"referenced_table":{"schema":"shared","name":"users"},"referenced_columns":["id"],"on_update":"no_action","on_delete":"restrict","deferral":"deferrable_deferred","not_valid":true}}),
        json!({"kind":"validate_constraint","table":table(),"name":"fk"}),
        json!({"kind":"drop_constraint","table":table(),"name":"fk"}),
        json!({"kind":"create_index","index":index()}),
        json!({"kind":"drop_index","index":{"schema":"tenant/東京","name":"orders_ix"}}),
        json!({"kind":"reindex","index":{"schema":"tenant/東京","name":"orders_ix"}}),
    ];
    for command in commands {
        let statement = decode(PayloadClass::Transactional, command).unwrap();
        assert!(!statement.requires_autocommit());
        assert!(!statement.sql().contains("IF NOT EXISTS"));
    }
    assert_eq!(decode(PayloadClass::Transactional,json!({"kind":"create_table","table":table(),"columns":[{"name":"id","scalar":"int64","nullable":false}]})).unwrap().sql(), "CREATE TABLE \"tenant/東京\".\"orders\" (\"id\" pg_catalog.int8 NOT NULL)");
}
#[test]
fn concurrent_payloads_cannot_sneak_into_the_transactional_grammar() {
    for value in [
        json!({"kind":"create_index","index":index()}),
        json!({"kind":"drop_index","index":{"schema":"tenant/東京","name":"orders_ix"}}),
        json!({"kind":"reindex","index":{"schema":"tenant/東京","name":"orders_ix"}}),
    ] {
        let ordinary = decode(PayloadClass::Transactional, value.clone()).unwrap();
        let concurrent = decode(PayloadClass::Concurrent, value).unwrap();
        assert!(!ordinary.requires_autocommit());
        assert!(concurrent.requires_autocommit());
        assert_ne!(ordinary.sql(), concurrent.sql());
    }
    assert!(
        decode(
            PayloadClass::Concurrent,
            json!({"kind":"create_schema","name":"x"})
        )
        .is_err()
    );
    let mut value = index();
    value["concurrently"] = json!(true);
    assert!(
        decode(
            PayloadClass::Transactional,
            json!({"kind":"create_index","index":value})
        )
        .is_err()
    );
}
#[test]
fn unknown_fields_duplicate_keys_missing_fields_and_raw_expression_paths_are_rejected() {
    for value in [
        json!({"kind":"native_script","sql":"COMMIT"}),
        json!({"kind":"create_schema","name":"x","sql":"DROP SCHEMA public"}),
        json!({"kind":"add_nullable_column","table":table(),"name":"x","scalar":"text","default":"now()"}),
        json!({"kind":"create_table","table":table(),"columns":[{"name":"id","scalar":"text"}]}),
    ] {
        assert!(matches!(
            decode(PayloadClass::Transactional, value),
            Err(PayloadCause::Codec(_))
        ));
    }
    let duplicate = br#"{"kind":"create_schema","name":"a","name":"b"}"#;
    assert!(
        matches!(PayloadCodec.decode(PayloadClass::Transactional,duplicate,limits(),sql_limits()), Err(PayloadCause::Codec(cause)) if cause.code == CodecErrorCode::DuplicateKey)
    );
}
#[test]
fn utf8_byte_and_relational_constraints_retain_original_sql_validation_causes() {
    assert!(
        matches!(decode(PayloadClass::Transactional,json!({"kind":"create_schema","name":"界".repeat(22)})), Err(PayloadCause::Sql(cause)) if cause.violation == sql::SqlBuildViolation::IdentifierTooLong && cause.observed == Some(66) && cause.limit == Some(63))
    );
    let value = json!({"kind":"create_table","table":table(),"columns":[{"name":"x","scalar":"int64","nullable":true},{"name":"x","scalar":"int64","nullable":true}]});
    assert!(
        matches!(decode(PayloadClass::Transactional,value),Err(PayloadCause::Sql(cause)) if cause.violation == sql::SqlBuildViolation::DuplicateColumn)
    );
    let mut value = index();
    value["unique"] = json!(false);
    value["nulls_not_distinct"] = json!(true);
    assert!(
        matches!(decode(PayloadClass::Transactional,json!({"kind":"create_index","index":value})),Err(PayloadCause::Sql(cause)) if cause.violation == sql::SqlBuildViolation::InvalidIndexOptions)
    );
}
#[test]
fn input_and_generated_statement_budgets_reject_before_any_dispatch() {
    let bytes = br#"{"kind":"create_schema","name":"tenant"}"#;
    let mut small = limits();
    small.max_bytes.0 = "4".into();
    assert!(
        matches!(PayloadCodec.decode(PayloadClass::Transactional,bytes,small,sql_limits()),Err(PayloadCause::Codec(cause)) if cause.code == CodecErrorCode::ResourceLimit)
    );
    let mut small = sql_limits();
    small.statement_bytes = 8;
    assert!(
        matches!(PayloadCodec.decode(PayloadClass::Transactional,bytes,limits(),small),Err(PayloadCause::Sql(cause)) if cause.violation == sql::SqlBuildViolation::StatementBudget)
    );
}
