#![cfg(any(target_os = "linux", target_os = "macos", windows))]
use migra_adapter_sqlite::shadow::{
    Action, CascadePair, FileRefusal, Kind, Position, Reason, Shadow,
};
use migra_sqlite_schema::catalog::Entry;

fn table(name: &str, sql: &str) -> Entry {
    Entry {
        kind: "table".into(),
        name: name.into(),
        table: name.into(),
        sql: Some(sql.into()),
    }
}

fn shadow(objects: &[Entry]) -> Shadow {
    let mut shadow = Shadow::empty().unwrap();
    shadow.load(objects).unwrap();
    shadow
}

fn refused(shadow: &mut Shadow, file: &str, protected: &[&str]) -> FileRefusal {
    let protected: Vec<String> = protected.iter().map(|name| (*name).into()).collect();
    shadow.apply(file.as_bytes(), &protected).unwrap_err()
}

fn at(line: usize, column: usize) -> Option<Position> {
    Some(Position { line, column })
}

#[test]
fn allowed_statements_keep_their_exact_spans() {
    let mut shadow = shadow(&[]);
    let file = "-- first file\nCREATE TABLE t (a INTEGER, b TEXT);\n  CREATE UNIQUE INDEX t_a ON t (a);\nCREATE VIEW v AS SELECT a FROM t;\nCREATE TRIGGER tr AFTER INSERT ON t BEGIN UPDATE t SET b = 'x' WHERE a = new.a; END;\nALTER TABLE t ADD COLUMN c TEXT;\nALTER TABLE t RENAME COLUMN c TO d;\nALTER TABLE t DROP COLUMN d;\nINSERT INTO t (a) VALUES (1);;\nUPDATE t SET b = 'y';\nDELETE FROM t WHERE a = 2;\nPRAGMA foreign_keys = OFF;\nPRAGMA defer_foreign_keys = TRUE;\nDROP TRIGGER tr;\nDROP VIEW v;\nDROP INDEX t_a;\nALTER TABLE t RENAME TO u;\nDROP TABLE u";
    let report = shadow.apply(file.as_bytes(), &[]).unwrap();
    let kinds: Vec<_> = report.statements.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        [
            Kind::CreateTable,
            Kind::CreateIndex,
            Kind::CreateView,
            Kind::CreateTrigger,
            Kind::AlterTable,
            Kind::AlterTable,
            Kind::AlterTable,
            Kind::Insert,
            Kind::Update,
            Kind::Delete,
            Kind::ForeignKeys(false),
            Kind::DeferForeignKeys(true),
            Kind::DropTrigger,
            Kind::DropView,
            Kind::DropIndex,
            Kind::AlterTable,
            Kind::DropTable,
        ]
    );
    // Spans tile the file exactly; an empty statement joins the next span.
    let joined: String = report.statements.iter().map(|s| s.sql.as_str()).collect();
    assert_eq!(joined, file);
    assert_eq!(
        report.statements[8].position,
        Position {
            line: 10,
            column: 1
        }
    );
    assert_eq!(
        report.statements[0].position,
        Position { line: 2, column: 1 }
    );
    assert_eq!(
        report.statements[1].position,
        Position { line: 3, column: 3 }
    );
    assert!(report.statements[0].sql.starts_with("-- first file\n"));
    assert!(report.before.objects.is_empty() && report.after.objects.is_empty());
}

#[test]
fn other_statements_are_refused_before_effects() {
    let mut shadow = shadow(&[table("t", "CREATE TABLE t (a INTEGER)")]);
    for (file, reason) in [
        ("BEGIN;", Reason::Denied),
        ("SELECT 1;", Reason::Kind),
        ("CREATE TEMP TABLE x (a);", Reason::Denied),
        ("CREATE TEMPORARY VIEW x AS SELECT 1;", Reason::Denied),
        ("ATTACH ':memory:' AS other;", Reason::Denied),
        ("PRAGMA journal_mode = WAL;", Reason::Denied),
        ("PRAGMA foreign_keys;", Reason::Kind),
        ("PRAGMA quick_check;", Reason::Kind),
        ("PRAGMA foreign_key_check;", Reason::Kind),
        ("INSERT INTO t VALUES (?);", Reason::Parameter),
        ("INSERT INTO t VALUES (:a);", Reason::Parameter),
        ("INSERT INTO t VALUES (1) RETURNING a;", Reason::Rows),
        ("CREATE TABLE y (a);\nVACUUM;", Reason::Kind),
    ] {
        let refusal = refused(&mut shadow, file, &[]);
        assert_eq!(refusal.reason, reason, "{file}");
    }
    // The build decides whether these exist; either way nothing runs.
    for file in [
        "CREATE VIRTUAL TABLE f USING fts5(a);",
        "INSERT INTO t SELECT load_extension('x');",
    ] {
        let refusal = refused(&mut shadow, file, &[]);
        assert!(
            matches!(
                refusal.reason,
                Reason::Denied | Reason::Engine | Reason::Kind
            ),
            "{file}: {refusal:?}"
        );
    }
    assert_eq!(
        shadow
            .apply(b"INSERT INTO t VALUES (1);\0", &[])
            .unwrap_err()
            .reason,
        Reason::Nul
    );
    assert_eq!(
        shadow
            .apply(b"INSERT INTO t VALUES ('\xff');", &[])
            .unwrap_err()
            .reason,
        Reason::Encoding
    );
    // Nothing from a refused file stays.
    let after = shadow.snapshot(&[]).unwrap();
    assert_eq!(after.objects, [table("t", "CREATE TABLE t (a INTEGER)")]);
}

/// Statements of generated Wrangler migrations that make SQLite act on its
/// own tables or check rows internally.
#[test]
fn engine_work_of_generated_migrations_is_allowed() {
    let mut shadow = shadow(&[table(
        "results",
        "CREATE TABLE results (id TEXT PRIMARY KEY, value TEXT)",
    )]);
    let report = shadow
        .apply(
            b"CREATE TABLE events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT);
CREATE TABLE __new_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL DEFAULT '');
INSERT INTO __new_events SELECT sequence, coalesce(kind, '') FROM events;
DROP TABLE events;
ALTER TABLE __new_events RENAME TO events;
ALTER TABLE results ADD reason text NOT NULL;
ALTER TABLE results ADD note text CONSTRAINT note_json CHECK(note IS NULL OR json_valid(note));
CREATE TABLE guard (ok INTEGER CHECK(ok = 1));
INSERT INTO guard SELECT CASE WHEN EXISTS (SELECT 1 FROM pragma_foreign_key_check) THEN 0 ELSE 1 END;
DROP TABLE guard;",
            &["d1_migrations".to_owned()],
        )
        .unwrap();
    assert!(
        report
            .after
            .objects
            .iter()
            .any(|entry| entry.name == "events")
    );
    // RETURNING still returns rows wherever it appears.
    assert_eq!(
        refused(
            &mut shadow,
            "UPDATE results SET value = 'x' RETURNING id;",
            &[]
        )
        .reason,
        Reason::Rows
    );
}

#[test]
fn a_runaway_statement_stops_at_the_budget() {
    let mut shadow = shadow(&[table("t", "CREATE TABLE t (a INTEGER)")]);
    let runaway = "INSERT INTO t SELECT x FROM (WITH RECURSIVE c(x) AS \
                   (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT x FROM c);";
    assert_eq!(refused(&mut shadow, runaway, &[]).reason, Reason::Budget);
    // The file rolled back, and the next one starts with a fresh budget.
    let report = shadow
        .apply(
            b"INSERT INTO t SELECT x FROM (WITH RECURSIVE c(x) AS \
              (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 1000) SELECT x FROM c);",
            &[],
        )
        .unwrap();
    assert_eq!(report.statements.len(), 1);
}

#[test]
fn protected_names_are_refused_in_any_quoting() {
    let ledger = table(
        "d1_migrations",
        "CREATE TABLE d1_migrations (id INTEGER PRIMARY KEY, name TEXT)",
    );
    let orders = table(
        "orders",
        "CREATE TABLE orders (id INTEGER PRIMARY KEY AUTOINCREMENT)",
    );
    let mut shadow = shadow(&[ledger, orders]);
    for file in [
        "CREATE TABLE \"_migra_x\" (a);",
        "INSERT INTO [sqlite_sequence] VALUES ('t', 1);",
        "CREATE TABLE `_CF_x` (a);",
        "CREATE VIEW v AS SELECT * FROM `D1_MIGRATIONS`;",
        "CREATE TRIGGER t AFTER INSERT ON orders BEGIN DELETE FROM \"d1_migrations\"; END;",
        "CREATE TRIGGER t AFTER INSERT ON orders BEGIN DELETE FROM 'd1_migrations'; END;",
        "CREATE TRIGGER t AFTER INSERT ON orders BEGIN INSERT INTO '_migra_head' VALUES (1); END;",
        "SELECT 1;\nDELETE FROM d1_migrations;",
    ] {
        // The authorizer usually refuses while preparing; the token check
        // covers the rest.
        let refusal = refused(&mut shadow, file, &["d1_migrations"]);
        assert!(
            matches!(
                refusal.reason,
                Reason::Protected | Reason::Denied | Reason::Kind
            ),
            "{file}: {refusal:?}"
        );
    }
    assert_eq!(
        refused(
            &mut shadow,
            "\n  DELETE FROM d1_migrations;",
            &["d1_migrations"]
        ),
        FileRefusal {
            reason: Reason::Denied,
            position: at(2, 3)
        }
    );
    assert_eq!(
        refused(
            &mut shadow,
            "INSERT INTO orders VALUES (1);\n INSERT INTO orders SELECT length(sqlite_version());",
            &[]
        ),
        FileRefusal {
            reason: Reason::Protected,
            position: at(2, 2)
        }
    );
    // The ledger leaves both schemas.
    let report = shadow
        .apply(b"CREATE TABLE extra (a);", &["d1_migrations".into()])
        .unwrap();
    assert!(
        report
            .after
            .objects
            .iter()
            .all(|entry| entry.name != "d1_migrations")
    );
}

#[test]
fn constraint_indexes_are_created_and_dropped_under_their_own_names() {
    let mut shadow = shadow(&[]);
    let file = "CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE);
CREATE TABLE tags (name TEXT PRIMARY KEY, a INTEGER, b INTEGER, UNIQUE (a, b));
CREATE TABLE customers_new (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE);
INSERT INTO customers_new SELECT id, email FROM customers;
DROP TABLE customers;
ALTER TABLE customers_new RENAME TO customers;";
    let report = shadow.apply(file.as_bytes(), &[]).unwrap();
    let mut indexes: Vec<_> = report
        .after
        .objects
        .iter()
        .filter(|entry| entry.kind == "index")
        .map(|entry| entry.name.as_str())
        .collect();
    indexes.sort_unstable();
    assert_eq!(
        indexes,
        [
            "sqlite_autoindex_customers_1",
            "sqlite_autoindex_tags_1",
            "sqlite_autoindex_tags_2"
        ]
    );
    // A constraint on the ledger is still refused.
    assert_eq!(
        refused(
            &mut shadow,
            "CREATE TABLE d1_migrations (name TEXT UNIQUE);",
            &["d1_migrations"]
        )
        .reason,
        Reason::Denied
    );
}

#[test]
fn authorizer_refuses_ledger_writes_through_triggers() {
    let mut shadow = shadow(&[
        table("d1_migrations", "CREATE TABLE d1_migrations (id INTEGER PRIMARY KEY, name TEXT)"),
        table("orders", "CREATE TABLE orders (id INTEGER PRIMARY KEY)"),
        Entry {
            kind: "trigger".into(),
            name: "orders_log".into(),
            table: "orders".into(),
            sql: Some("CREATE TRIGGER orders_log AFTER INSERT ON orders BEGIN INSERT INTO d1_migrations (name) VALUES ('x'); END".into()),
        },
        Entry {
            kind: "view".into(),
            name: "history".into(),
            table: "history".into(),
            sql: Some("CREATE VIEW history AS SELECT name FROM d1_migrations".into()),
        },
    ]);
    assert_eq!(
        refused(
            &mut shadow,
            "INSERT INTO orders VALUES (1);",
            &["d1_migrations"]
        )
        .reason,
        Reason::Denied
    );
    assert_eq!(
        refused(
            &mut shadow,
            "CREATE TABLE copy AS SELECT * FROM history;",
            &["d1_migrations"]
        )
        .reason,
        Reason::Denied
    );
    // Without that ledger protected the same file runs.
    shadow
        .apply(b"INSERT INTO orders VALUES (1);", &[])
        .unwrap();
}

/// Foreign key checks read the tables whose rows, definition or parent the
/// file may change, never the rest of the schema.
#[test]
fn foreign_key_checks_read_only_changed_tables_and_their_children() {
    let schema = [
        table("parent", "CREATE TABLE parent (id INTEGER PRIMARY KEY)"),
        table(
            "child",
            "CREATE TABLE child (id INTEGER PRIMARY KEY, parent INTEGER REFERENCES parent(id) ON DELETE CASCADE)",
        ),
        table(
            "grandchild",
            "CREATE TABLE grandchild (id INTEGER PRIMARY KEY, child INTEGER REFERENCES child(id))",
        ),
        table("other", "CREATE TABLE other (id INTEGER PRIMARY KEY)"),
        table(
            "elsewhere",
            "CREATE TABLE elsewhere (id INTEGER PRIMARY KEY, other INTEGER REFERENCES other(id))",
        ),
        table("free", "CREATE TABLE free (id INTEGER PRIMARY KEY)"),
    ];
    let report = shadow(&schema)
        .apply(
            b"PRAGMA defer_foreign_keys = ON;
DELETE FROM parent WHERE id = 1;
PRAGMA defer_foreign_keys = OFF;
INSERT INTO other VALUES (1);
INSERT INTO free VALUES (1);",
            &[],
        )
        .unwrap();
    // A cascade from `parent` changes `child`, whose own child must hold.
    assert_eq!(report.statements[2].checked, ["child", "grandchild"]);
    assert!(report.statements[1].checked.is_empty());
    assert_eq!(report.checked, ["child", "elsewhere", "grandchild"]);
    // A rebuild changes the definition of the parent its children name.
    let report = shadow(&schema)
        .apply(
            b"PRAGMA defer_foreign_keys = ON;
CREATE TABLE __new_other (id INTEGER PRIMARY KEY, note TEXT);
INSERT INTO __new_other (id) SELECT id FROM other;
DROP TABLE other;
ALTER TABLE __new_other RENAME TO other;
PRAGMA defer_foreign_keys = OFF;",
            &[],
        )
        .unwrap();
    assert_eq!(report.checked, ["elsewhere"]);
    assert_eq!(report.statements[5].checked, ["elsewhere"]);
    // A file that changes no table with or under a foreign key checks none.
    let report = shadow(&schema)
        .apply(b"INSERT INTO free VALUES (2);", &[])
        .unwrap();
    assert!(report.checked.is_empty());
}

/// A parent and a child whose rows only the target has.
fn family() -> Shadow {
    shadow(&[
        table(
            "parent",
            "CREATE TABLE parent (id INTEGER PRIMARY KEY, name TEXT NOT NULL)",
        ),
        table(
            "child",
            "CREATE TABLE child (id INTEGER PRIMARY KEY, parent INTEGER NOT NULL REFERENCES parent(id))",
        ),
    ])
}

#[test]
fn constraints_that_depend_on_rows_are_left_to_the_target() {
    let mut shadow = family();
    for file in [
        "INSERT INTO child VALUES (1, 9);",
        "INSERT INTO child VALUES (1, (SELECT id FROM parent WHERE name = 'x'));",
        "PRAGMA defer_foreign_keys = ON;\nINSERT INTO child VALUES (1, 9);",
        "PRAGMA defer_foreign_keys = ON;\nINSERT INTO child VALUES (1, 9);\nPRAGMA defer_foreign_keys = OFF;\nUPDATE child SET id = 2;",
    ] {
        let report = shadow.apply(file.as_bytes(), &[]).unwrap();
        // The batch still checks the table on the target.
        assert_eq!(report.checked, ["child"], "{file}");
    }
    // What does not depend on rows is still refused here.
    for file in [
        "INSERT INTO parent VALUES (1, json('{'));",
        "INSERT INTO parent VALUES (1);",
        // It would end the transaction of the whole file.
        "INSERT OR ROLLBACK INTO child VALUES (1, NULL);",
    ] {
        assert_eq!(
            refused(&mut shadow, file, &[]).reason,
            Reason::Engine,
            "{file}"
        );
    }
}

#[test]
fn a_with_clause_does_not_hide_the_statement_after_it() {
    let mut shadow = family();
    let file = "REPLACE INTO child VALUES (1, 1);
WITH p AS (SELECT id FROM parent) UPDATE child SET parent = (SELECT id FROM p);
with p(\"as\") as (select (1)) delete from child;
WITH RECURSIVE a(x) AS NOT MATERIALIZED (VALUES (1) UNION ALL SELECT x + 1 FROM a WHERE x < 3), b AS (SELECT x FROM a) INSERT INTO child SELECT x, x FROM b;";
    let report = shadow.apply(file.as_bytes(), &[]).unwrap();
    let kinds: Vec<_> = report.statements.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        [Kind::Insert, Kind::Update, Kind::Delete, Kind::Insert]
    );
    for (file, reason) in [
        ("WITH p AS (SELECT 1) SELECT * FROM p;", Reason::Kind),
        (
            "WITH p AS (SELECT 1) UPDATE child SET id = 1 RETURNING id;",
            Reason::Rows,
        ),
        ("WITH p AS (SELECT 1) DELETE FROM parent;", Reason::Denied),
    ] {
        let refusal = refused(&mut shadow, file, &["parent"]);
        assert_eq!(refusal.reason, reason, "{file}");
    }
}

#[test]
fn drop_table_reports_existing_cascading_children() {
    let mut shadow = shadow(&[
        table("parent", "CREATE TABLE parent (id INTEGER PRIMARY KEY)"),
        table(
            "cascade_child",
            "CREATE TABLE cascade_child (p INTEGER REFERENCES parent(id) ON DELETE CASCADE)",
        ),
        table(
            "null_child",
            "CREATE TABLE null_child (p INTEGER REFERENCES Parent(id) ON DELETE SET NULL)",
        ),
        table(
            "default_child",
            "CREATE TABLE default_child (p INTEGER DEFAULT 0 REFERENCES parent(id) ON DELETE SET DEFAULT)",
        ),
        table(
            "plain_child",
            "CREATE TABLE plain_child (p INTEGER REFERENCES parent(id))",
        ),
    ]);
    let file = "CREATE TABLE fresh (p INTEGER REFERENCES parent(id) ON DELETE CASCADE);\n  DROP TABLE IF EXISTS \"parent\";";
    let report = shadow.apply(file.as_bytes(), &[]).unwrap();
    let position = Position { line: 2, column: 3 };
    let pair = |child: &str, action, default: Option<&str>| CascadePair {
        parent: "parent".into(),
        child: child.into(),
        action,
        position,
        columns: vec![("p".into(), default.map(Into::into))],
    };
    let mut pairs = report.cascades.clone();
    pairs.sort_by(|a, b| a.child.cmp(&b.child));
    assert_eq!(
        pairs,
        [
            pair("cascade_child", Action::Cascade, None),
            pair("default_child", Action::SetDefault, Some("0")),
            pair("null_child", Action::SetNull, None),
        ]
    );
    let names = |catalog: &migra_sqlite_schema::catalog::Catalog| {
        catalog
            .objects
            .iter()
            .map(|entry| entry.name.clone())
            .collect::<Vec<_>>()
    };
    assert!(names(&report.before).contains(&"parent".into()));
    assert!(!names(&report.after).contains(&"parent".into()));
    assert!(names(&report.after).contains(&"fresh".into()));
    assert!(
        report
            .after
            .foreign_keys
            .iter()
            .any(|key| key.table == "fresh")
    );
}
