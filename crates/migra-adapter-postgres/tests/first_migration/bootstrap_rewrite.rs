use super::*;
use migra_adapter_postgres::payload::{PayloadClass, PayloadCodec};
use migra_contracts::{UInt64Decimal, commands::CodecLimits};
use serde_json::json;

#[test]
#[ignore = "devtools run test:postgres-bootstrap-rewrite provisions an isolated PostgreSQL fixture"]
fn folded_empty_table_has_the_same_order_types_nullability_and_owner() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let fixture = Fixture::from_runner();
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut session = fixture.connect(deadline).await;
        let limits = CodecLimits { max_bytes: UInt64Decimal("65536".into()), max_items: UInt64Decimal("4096".into()), max_depth: 16 };
        let sql_limits = SqlBuildLimits { statement_bytes: 65536, columns: 1600 };
        let table = json!({"schema":"public","name":"source_table"});
        let first = json!({"kind":"create_table","table":table,"columns":[{"name":"id","scalar":"int64","nullable":false}]});
        let second = json!({"kind":"add_nullable_column","table":table,"name":"new label","scalar":"text"});
        let first = serde_json::to_vec(&first).unwrap();
        let second = serde_json::to_vec(&second).unwrap();
        let codec = PayloadCodec;
        let mut folded = codec.fold_bootstrap_table(&first, &second, limits.clone(), sql_limits).unwrap().unwrap();
        assert_eq!(folded["columns"][1], json!({"name":"new label","scalar":"text","nullable":true}));
        let mut foreign: serde_json::Value = serde_json::from_slice(&second).unwrap();
        foreign["table"]["name"] = json!("other_table");
        assert!(codec.fold_bootstrap_table(&first, &serde_json::to_vec(&foreign).unwrap(), limits.clone(), sql_limits).unwrap().is_none());
        foreign["table"]["name"] = json!("source_table");
        foreign["name"] = json!("id");
        assert!(codec.fold_bootstrap_table(&first, &serde_json::to_vec(&foreign).unwrap(), limits.clone(), sql_limits).unwrap().is_none());
        foreign["default"] = json!("unsupported");
        assert!(codec.fold_bootstrap_table(&first, &serde_json::to_vec(&foreign).unwrap(), limits.clone(), sql_limits).is_err());
        folded["table"]["name"] = json!("folded_table");
        for bytes in [&first, &second, &serde_json::to_vec(&folded).unwrap()] {
            let sql = codec.decode(PayloadClass::Transactional, bytes, limits.clone(), sql_limits).unwrap();
            let stmt = session.prepare(sql.sql(), &[], deadline).await.unwrap();
            session.execute(&stmt, &[], deadline).await.unwrap();
        }
        let compare = session.prepare(r#"WITH shape AS (
            SELECT c.relname, c.relowner, c.relacl, c.relkind, c.relpersistence, c.relrowsecurity,
                pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(a.attname,a.atttypid,a.atttypmod,a.attnotnull,a.atthasdef,a.attidentity,a.attgenerated) ORDER BY a.attnum) AS columns
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
            WHERE n.nspname = 'public' AND c.relname IN ('source_table','folded_table')
            GROUP BY c.oid
        )
        SELECT (SELECT pg_catalog.to_jsonb(s) - 'relname' FROM shape s WHERE relname = 'source_table')
            = (SELECT pg_catalog.to_jsonb(s) - 'relname' FROM shape s WHERE relname = 'folded_table'),
            NOT EXISTS (SELECT FROM public.source_table), NOT EXISTS (SELECT FROM public.folded_table)"#,
            &[], deadline).await.unwrap();
        let result = session.query(&compare, &[], QueryLimits { rows: 1, cell_bytes: 8, total_bytes: 2048 }, deadline).await.unwrap();
        assert!(matches!(result.rows(), [row] if matches!(row.as_slice(), [
            QueryValue::Boolean(true), QueryValue::Boolean(true), QueryValue::Boolean(true),
        ])));
    });
}
