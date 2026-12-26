#![cfg(any(target_os = "linux", target_os = "macos", windows))]
//! The catalog and ledger SQL shared with D1, run against a real file.
use migra_adapter_sqlite::shadow::Shadow;
use migra_sqlite_schema::{
    Row, Statement, catalog, journal,
    ledger::{self, Cell, Refusal, Scalar, Spec},
};
use rusqlite::{Connection, params_from_iter, types::ValueRef};
use serde_json::Value;
use std::path::PathBuf;

struct File(PathBuf, Connection);

impl Drop for File {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn file(name: &str) -> File {
    let path = std::env::temp_dir().join(format!(
        "migra-shared-sql-{name}-{}.sqlite",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch("PRAGMA foreign_keys = ON; CREATE TABLE _migra_guard (id INTEGER PRIMARY KEY CHECK(id = 1)) STRICT;")
        .unwrap();
    File(path, connection)
}

fn run(connection: &Connection, batch: &[Statement]) -> Vec<Vec<Row>> {
    batch
        .iter()
        .map(|statement| {
            let mut prepared = connection.prepare(&statement.sql).unwrap();
            let names: Vec<_> = prepared.column_names().map(str::to_owned).collect();
            let mut rows = prepared.query(params_from_iter(&statement.params)).unwrap();
            let mut out = vec![];
            while let Some(row) = rows.next().unwrap() {
                let mut record = Row::new();
                for (i, name) in names.iter().enumerate() {
                    let value = match row.get_ref(i).unwrap() {
                        ValueRef::Null => Value::Null,
                        ValueRef::Integer(v) => Value::from(v),
                        ValueRef::Real(v) => Value::from(v),
                        ValueRef::Text(v) => Value::from(std::str::from_utf8(v).unwrap()),
                        ValueRef::Blob(_) => panic!("blob result"),
                    };
                    record.insert(name.clone(), value);
                }
                out.push(record);
            }
            out
        })
        .collect()
}

/// Run the guard as the bootstrap batch does and report whether it held.
fn holds(connection: &Connection, (condition, params): (String, Vec<String>)) -> bool {
    let inserted = connection.execute(
        &format!("INSERT INTO _migra_guard (id) VALUES (CASE WHEN {condition} THEN 1 ELSE 0 END)"),
        params_from_iter(&params),
    );
    connection.execute("DELETE FROM _migra_guard", []).unwrap();
    inserted.is_ok()
}

fn observe(connection: &Connection) -> catalog::Catalog {
    let first = run(connection, &[catalog::objects()]).pop().unwrap();
    let (entries, batch) = catalog::details(first, false).unwrap();
    catalog::assemble(entries, run(connection, &batch), false).unwrap()
}

#[test]
fn catalog_reads_definitions_and_guards_changes() {
    let File(_, ref connection) = file("catalog");
    connection
        .execute_batch(
            "CREATE TABLE customers (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT COLLATE NOCASE UNIQUE);
             CREATE TABLE orders (id INTEGER PRIMARY KEY, code TEXT NOT NULL DEFAULT 'x', customer INTEGER REFERENCES customers(id) ON DELETE CASCADE, total REAL GENERATED ALWAYS AS (id * 2) VIRTUAL, UNIQUE (code DESC));
             CREATE INDEX orders_customer ON orders (customer) WHERE customer IS NOT NULL;
             CREATE VIEW recent AS SELECT id FROM orders;
             CREATE TRIGGER orders_touch AFTER INSERT ON orders BEGIN UPDATE orders SET code = code WHERE id = new.id; END;
             CREATE TABLE _migra_head (id INTEGER PRIMARY KEY);",
        )
        .unwrap();
    let observed = observe(connection);
    let names: Vec<_> = observed.objects.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "orders_customer",
            "sqlite_autoindex_customers_1",
            "sqlite_autoindex_orders_1",
            "customers",
            "orders",
            "orders_touch",
            "recent"
        ]
    );
    let autoindex = observed
        .indexes
        .iter()
        .find(|index| index.name == "sqlite_autoindex_orders_1")
        .unwrap();
    assert_eq!((autoindex.unique, autoindex.origin.as_str()), (true, "u"));
    assert!(
        autoindex.columns[0].descending && autoindex.columns[0].name.as_deref() == Some("code")
    );
    let email = observed
        .indexes
        .iter()
        .find(|index| index.table == "customers" && index.origin == "u")
        .unwrap();
    assert_eq!(email.columns[0].collation, "NOCASE");
    assert!(
        observed
            .indexes
            .iter()
            .any(|index| index.name == "orders_customer" && index.partial)
    );
    let key = &observed.foreign_keys[0];
    assert_eq!(
        (
            key.table.as_str(),
            key.parent.as_str(),
            key.on_delete.as_str()
        ),
        ("orders", "customers", "CASCADE")
    );
    let generated = observed.columns.iter().find(|c| c.name == "total").unwrap();
    assert_eq!(generated.hidden, 2);
    fn has_null(value: &Value) -> bool {
        match value {
            Value::Null => true,
            Value::Array(items) => items.iter().any(has_null),
            Value::Object(fields) => fields.values().any(has_null),
            _ => false,
        }
    }
    let evidence = serde_json::to_value(&observed).unwrap();
    assert!(!has_null(&evidence), "{evidence}");
    assert!(observed.unsupported.is_empty());

    let guard = || catalog::unchanged(&observed.objects, false).unwrap();
    assert!(holds(connection, guard()));
    // Migra and engine rows stay outside the comparison.
    connection
        .execute("INSERT INTO customers (email) VALUES ('a')", [])
        .unwrap();
    connection
        .execute_batch("CREATE TABLE _migra_run (id TEXT)")
        .unwrap();
    assert!(holds(connection, guard()));
    connection
        .execute_batch("CREATE INDEX extra ON orders (code)")
        .unwrap();
    assert!(!holds(connection, guard()));
    connection.execute_batch("DROP INDEX extra").unwrap();
    assert!(holds(connection, guard()));
    // A definition that differs only in case is a different schema.
    connection
        .execute_batch("DROP VIEW recent; CREATE VIEW recent AS select id FROM orders;")
        .unwrap();
    assert!(!holds(connection, guard()));
    assert_eq!(observe(connection).objects.len(), observed.objects.len());

    // An adopted ledger leaves the business guard for its own guard; names
    // fold as SQLite resolves them.
    connection
        .execute_batch("CREATE TABLE Ledger (version INTEGER PRIMARY KEY)")
        .unwrap();
    let current = observe(connection);
    let ledgers = ["ledger".to_owned()];
    let business = current.business(&ledgers);
    let fixed: Vec<_> = current
        .objects
        .iter()
        .filter(|entry| entry.table == "Ledger")
        .cloned()
        .collect();
    assert_eq!(fixed.len(), 1);
    let business_guard =
        || catalog::business_unchanged(&business.objects, &ledgers, false).unwrap();
    let ledger_guard = || catalog::ledger_unchanged(&fixed, "LEDGER", false).unwrap();
    assert!(holds(connection, business_guard()));
    assert!(holds(connection, ledger_guard()));
    assert!(!holds(connection, guard()));
    connection
        .execute_batch("CREATE INDEX ledger_version ON Ledger (version DESC)")
        .unwrap();
    assert!(holds(connection, business_guard()));
    assert!(!holds(connection, ledger_guard()));
    connection
        .execute_batch("DROP INDEX ledger_version")
        .unwrap();
    connection
        .execute_batch("CREATE INDEX extra ON orders (code)")
        .unwrap();
    assert!(!holds(connection, business_guard()));
    assert!(holds(connection, ledger_guard()));
}

#[test]
fn catalog_lists_virtual_tables_as_unsupported() {
    let File(_, ref connection) = file("virtual");
    // Detection reads the stored definition, so no module is needed here.
    let entry = catalog::Entry {
        kind: "table".into(),
        name: "v".into(),
        table: "v".into(),
        sql: Some("CREATE VIRTUAL TABLE v USING fts5(a)".into()),
    };
    let row = |entry: &catalog::Entry| {
        Row::from([
            ("kind".into(), Value::from(entry.kind.clone())),
            ("name".into(), Value::from(entry.name.clone())),
            ("table".into(), Value::from(entry.table.clone())),
            ("sql".into(), Value::from(entry.sql.clone().unwrap())),
        ])
    };
    let (entries, batch) = catalog::details(vec![row(&entry)], false).unwrap();
    // The virtual table is never passed to a pragma function.
    assert_eq!(batch[0].params, ["[]"]);
    let mut second = run(connection, &batch[..4]);
    second.push(vec![row(&entry)]);
    let observed = catalog::assemble(entries, second, false).unwrap();
    assert_eq!(observed.unsupported, [entry]);
}

fn spec(columns: &[(&str, Scalar)], key: &[&str]) -> Spec {
    Spec {
        table: "d1_migrations".into(),
        columns: columns.iter().map(|(n, s)| ((*n).into(), *s)).collect(),
        key: key.iter().map(|k| (*k).into()).collect(),
        sequence: false,
    }
}

fn read(connection: &Connection, spec: &Spec) -> Result<ledger::Observed, Refusal> {
    let definition = ledger::admit(spec, run(connection, &ledger::definition(spec)))?;
    let rows = run(connection, &[ledger::rows(spec)]).pop().unwrap();
    ledger::read(spec, definition, rows)
}

#[test]
fn an_autoincrement_ledger_reports_its_sequence_row() {
    let File(_, ref connection) = file("sequence");
    // The ledger Wrangler 4.147.0 creates.
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS \"d1_migrations\"(
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                name       TEXT UNIQUE,
                applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
            );",
        )
        .unwrap();
    let spec = spec(&[("id", Scalar::Integer), ("name", Scalar::Text)], &["id"]);
    let definition = ledger::admit(&spec, run(connection, &ledger::definition(&spec))).unwrap();
    assert!(ledger::autoincrement(&definition));
    let sequence = || {
        ledger::read_sequence(
            run(connection, &[ledger::sequence(&definition.table)])
                .pop()
                .unwrap(),
        )
    };
    // No row until the first insert, then the highest id ever given.
    assert_eq!(sequence(), Ok(None));
    connection
        .execute_batch(
            "INSERT INTO d1_migrations (name) VALUES ('a.sql'), ('b.sql');
             DELETE FROM d1_migrations WHERE name = 'b.sql';",
        )
        .unwrap();
    assert_eq!(sequence(), Ok(Some("2".into())));
    connection
        .execute_batch("UPDATE sqlite_sequence SET seq = 0 WHERE name = 'd1_migrations'")
        .unwrap();
    assert_eq!(sequence(), Ok(Some("0".into())));
}

/// An adoption that creates the ledger commits when the database is still
/// empty or already has that same empty ledger, and leaves nothing otherwise.
#[test]
fn a_created_ledger_is_compared_with_the_one_that_is_there() {
    let mut spec = spec(&[("id", Scalar::Integer), ("name", Scalar::Text)], &["id"]);
    spec.table = "history".into();
    spec.sequence = true;
    let create = "CREATE TABLE IF NOT EXISTS \"history\"(\n\tid INTEGER PRIMARY KEY AUTOINCREMENT,\n\tname TEXT UNIQUE\n)";
    let (fixed, objects) = Shadow::created(create, &spec).unwrap();
    assert_eq!((fixed.rows.len(), &fixed.sequence), (0, &Some(None)));
    assert_eq!(objects.len(), 2, "{objects:?}");
    for (index, (there, commits)) in [
        ("", true),
        (create, true),
        ("CREATE TABLE history (id INTEGER, name TEXT)", false),
        ("CREATE TABLE orders (id INTEGER)", false),
        (
            "CREATE TABLE history(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE);
             INSERT INTO history (name) VALUES ('a')",
            false,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let File(_, ref connection) = file(&format!("created-{index}"));
        connection.execute_batch("DROP TABLE _migra_guard").unwrap();
        connection.execute_batch(there).unwrap();
        let table = [spec.table.clone()];
        let conditions = vec![
            catalog::business_unchanged(&[], &table, false).unwrap(),
            catalog::ledger_unchanged(&objects, &spec.table, false).unwrap(),
            ledger::unchanged(&spec, &[]).unwrap(),
        ];
        let created = vec![Statement::sql(create)];
        let before = observe(connection).objects;
        connection.execute_batch("BEGIN").unwrap();
        let done = journal::adopt("o".into(), "b".into(), created, conditions)
            .iter()
            .all(|statement| {
                let params = params_from_iter(&statement.params);
                connection.execute(&statement.sql, params).is_ok()
            });
        connection
            .execute_batch(if done { "COMMIT" } else { "ROLLBACK" })
            .unwrap();
        assert_eq!(done, commits, "{there}");
        let after = observe(connection).objects;
        assert_eq!(after, if commits { objects.clone() } else { before });
    }
    spec.table = "sqlite_history".into();
    assert!(Shadow::created("CREATE TABLE sqlite_history (id)", &spec).is_err());
}

#[test]
fn ledger_rows_keep_storage_classes_and_detect_case_changes() {
    let File(_, ref connection) = file("ledger");
    connection
        .execute_batch(
            "CREATE TABLE d1_migrations (id INTEGER, name TEXT COLLATE NOCASE, checksum BLOB, twice INTEGER GENERATED ALWAYS AS (id * 2));
             INSERT INTO d1_migrations (id, name, checksum) VALUES (2, 'b.sql', NULL), (1, 'a.sql', x'00FF'), (10, NULL, x'');
             CREATE VIEW history AS SELECT * FROM d1_migrations;",
        )
        .unwrap();
    let full = spec(
        &[
            ("id", Scalar::Integer),
            ("NAME", Scalar::Text),
            ("checksum", Scalar::Blob),
        ],
        &["id"],
    );
    let observed = read(connection, &full).unwrap();
    assert_eq!(observed.definition.columns[1].name, "name");
    assert!(
        observed
            .definition
            .sql
            .starts_with("CREATE TABLE d1_migrations")
    );
    assert_eq!(
        observed.rows,
        [
            vec![
                Cell::Integer("1".into()),
                Cell::Text("a.sql".into()),
                Cell::Blob("00ff".into())
            ],
            vec![
                Cell::Integer("2".into()),
                Cell::Text("b.sql".into()),
                Cell::Null
            ],
            vec![
                Cell::Integer("10".into()),
                Cell::Null,
                Cell::Blob(String::new())
            ],
        ]
    );
    let guard = || ledger::unchanged(&full, &observed.canonical).unwrap();
    assert!(holds(connection, guard()));
    // NOCASE equality would hide this change; the comparison is binary.
    connection
        .execute("UPDATE d1_migrations SET name = 'A.SQL' WHERE id = 1", [])
        .unwrap();
    assert!(!holds(connection, guard()));
    connection
        .execute("UPDATE d1_migrations SET name = 'a.sql' WHERE id = 1", [])
        .unwrap();
    assert!(holds(connection, guard()));
    // A repeated row changes the count even though the set is the same.
    connection
        .execute(
            "INSERT INTO d1_migrations (id, name, checksum) VALUES (1, 'a.sql', x'00ff')",
            [],
        )
        .unwrap();
    assert!(!holds(connection, guard()));
    assert_eq!(read(connection, &full).unwrap_err(), Refusal::DuplicateKey);
    connection
        .execute(
            "DELETE FROM d1_migrations WHERE rowid = last_insert_rowid()",
            [],
        )
        .unwrap();
    // Blob versus text with the same bytes differs.
    connection
        .execute(
            "UPDATE d1_migrations SET checksum = '00ff' WHERE id = 1",
            [],
        )
        .unwrap();
    assert!(!holds(connection, guard()));
    assert_eq!(read(connection, &full).unwrap_err(), Refusal::ColumnType);
    connection
        .execute(
            "UPDATE d1_migrations SET checksum = x'00ff' WHERE id = 1",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO d1_migrations (id, name) VALUES (NULL, 'n.sql')",
            [],
        )
        .unwrap();
    assert_eq!(read(connection, &full).unwrap_err(), Refusal::NullKey);
    connection
        .execute("DELETE FROM d1_migrations WHERE id IS NULL", [])
        .unwrap();
    connection
        .execute(
            "INSERT INTO d1_migrations (id, name) VALUES ('x', 'n.sql')",
            [],
        )
        .unwrap();
    assert_eq!(read(connection, &full).unwrap_err(), Refusal::ColumnType);
    connection
        .execute("DELETE FROM d1_migrations WHERE id = 'x'", [])
        .unwrap();
    assert!(holds(connection, guard()));

    let generated = spec(
        &[("id", Scalar::Integer), ("twice", Scalar::Integer)],
        &["id"],
    );
    assert_eq!(read(connection, &generated).unwrap_err(), Refusal::Column);
    let unrequested_key = spec(&[("name", Scalar::Text)], &["id"]);
    assert_eq!(
        read(connection, &unrequested_key).unwrap_err(),
        Refusal::Column
    );
    let mut view = full.clone();
    view.table = "history".into();
    assert_eq!(read(connection, &view).unwrap_err(), Refusal::NotPlainTable);
    let mut missing = full.clone();
    missing.table = "absent".into();
    assert_eq!(read(connection, &missing).unwrap_err(), Refusal::Missing);
}

/// Guards whose fixed rows exceed one bound value are split at row
/// boundaries and still compare every row, as D1 needs for large schemas.
#[test]
fn guards_split_large_fixed_rows_and_refuse_oversized_rows() {
    let File(_, ref connection) = file("split");
    let filler = "x".repeat(4000);
    for table in 0..200 {
        connection
            .execute_batch(&format!(
                "CREATE TABLE t{table:03} (id INTEGER PRIMARY KEY, note TEXT DEFAULT '{filler}')"
            ))
            .unwrap();
    }
    let observed = observe(connection);
    let (condition, params) = catalog::unchanged(&observed.objects, true).unwrap();
    // Two or more chunks plus the D1 flag for each side of the comparison.
    assert!(params.len() >= 4, "{}", params.len());
    assert!(
        params
            .iter()
            .all(|value| value.len() <= migra_sqlite_schema::MAX_VALUE_BYTES)
    );
    assert!(holds(connection, (condition, params)));
    connection.execute_batch("DROP TABLE t199").unwrap();
    assert!(!holds(
        connection,
        catalog::unchanged(&observed.objects, true).unwrap()
    ));
    connection
        .execute_batch(&format!(
            "CREATE TABLE t199 (id INTEGER PRIMARY KEY, note TEXT DEFAULT '{filler}')"
        ))
        .unwrap();
    assert!(holds(
        connection,
        catalog::unchanged(&observed.objects, true).unwrap()
    ));
    connection
        .execute_batch(&format!(
            "CREATE TABLE huge (note TEXT DEFAULT '{}')",
            "y".repeat(migra_sqlite_schema::MAX_VALUE_BYTES)
        ))
        .unwrap();
    assert_eq!(
        catalog::unchanged(&observe(connection).objects, true).unwrap_err(),
        migra_sqlite_schema::Failure::Limit
    );

    connection
        .execute_batch("CREATE TABLE d1_migrations (id INTEGER PRIMARY KEY, name TEXT)")
        .unwrap();
    let name = "n".repeat(80);
    connection
        .execute(
            "WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < 10000) INSERT INTO d1_migrations SELECT i, ?1 || i FROM k",
            [&name],
        )
        .unwrap();
    let ledger = spec(&[("id", Scalar::Integer), ("name", Scalar::Text)], &["id"]);
    let observed = read(connection, &ledger).unwrap();
    assert_eq!(observed.rows.len(), ledger::MAX_ROWS);
    let guard = || ledger::unchanged(&ledger, &observed.canonical).unwrap();
    assert!(guard().1.len() >= 2);
    assert!(holds(connection, guard()));
    connection
        .execute(
            "UPDATE d1_migrations SET name = 'changed' WHERE id = 9999",
            [],
        )
        .unwrap();
    assert!(!holds(connection, guard()));
    connection
        .execute(
            "UPDATE d1_migrations SET name = ?1 || 9999 WHERE id = 9999",
            [&name],
        )
        .unwrap();
    assert!(holds(connection, guard()));
    connection
        .execute("INSERT INTO d1_migrations VALUES (10001, 'over')", [])
        .unwrap();
    assert_eq!(read(connection, &ledger).unwrap_err(), Refusal::Truncated);
}
