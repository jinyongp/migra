#![cfg(any(target_os = "linux", target_os = "macos", windows))]
//! Fixed migration files and their Wrangler ledger rows, run as the guarded
//! batch a D1 effect sends, against a real SQLite file.
use migra_adapter_sqlite::shadow::{Action, CascadePair, Kind, Shadow};
use migra_sqlite_schema::{
    Row, Statement, catalog,
    external_file::{self, FileStatement, Preserved, Recorded},
    ledger::{self, Scalar, Spec},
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

const LEDGER: &str = "CREATE TABLE IF NOT EXISTS \"d1_migrations\"(\n\t\tid         INTEGER PRIMARY KEY AUTOINCREMENT,\n\t\tname       TEXT UNIQUE,\n\t\tapplied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL\n);";

fn database(name: &str) -> File {
    let path = std::env::temp_dir().join(format!(
        "migra-external-file-{name}-{}.sqlite",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(&format!(
            "PRAGMA foreign_keys = ON;
            CREATE TABLE _migra_guard (id INTEGER PRIMARY KEY CHECK(id = 1)) STRICT;
            {LEDGER}
            INSERT INTO d1_migrations (name, applied_at) VALUES ('0001_init.sql', '2024-01-02 03:04:05');
            CREATE TABLE parent (id INTEGER PRIMARY KEY, label TEXT);
            CREATE TABLE cascade_child (id INTEGER PRIMARY KEY, p INTEGER REFERENCES parent(id) ON DELETE CASCADE);
            CREATE TABLE null_child (id INTEGER PRIMARY KEY, p INTEGER REFERENCES parent(id) ON DELETE SET NULL);
            INSERT INTO parent VALUES (1, 'a'), (2, 'b');
            INSERT INTO cascade_child VALUES (1, 1), (2, 2);
            INSERT INTO null_child VALUES (1, 1);"
        ))
        .unwrap();
    File(path, connection)
}

fn run(connection: &Connection, batch: &[Statement]) -> rusqlite::Result<Vec<Vec<Row>>> {
    batch
        .iter()
        .map(|statement| {
            let mut prepared = connection.prepare(&statement.sql)?;
            let names: Vec<_> = prepared.column_names().map(str::to_owned).collect();
            let mut rows = prepared.query(params_from_iter(&statement.params))?;
            let mut out = vec![];
            while let Some(row) = rows.next()? {
                let mut record = Row::new();
                for (i, name) in names.iter().enumerate() {
                    let value = match row.get_ref(i)? {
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
            Ok(out)
        })
        .collect()
}

/// The batch in one transaction, as D1 runs it: all or nothing.
fn atomic(connection: &Connection, batch: &[Statement]) -> bool {
    connection.execute_batch("BEGIN").unwrap();
    // The fence inserts the guard row first.
    let result = connection
        .execute("INSERT INTO _migra_guard (id) VALUES (1)", [])
        .map_err(|_| ())
        .and_then(|_| run(connection, batch).map_err(|_| ()))
        .and_then(|_| {
            connection
                .execute("DELETE FROM _migra_guard WHERE id = 1", [])
                .map_err(|_| ())
        });
    connection
        .execute_batch(if result.is_ok() { "COMMIT" } else { "ROLLBACK" })
        .unwrap();
    result.is_ok()
}

fn observe(connection: &Connection) -> catalog::Catalog {
    let first = run(connection, &[catalog::objects()])
        .unwrap()
        .pop()
        .unwrap();
    let (entries, batch) = catalog::details(first, false).unwrap();
    catalog::assemble(entries, run(connection, &batch).unwrap(), false).unwrap()
}

fn spec() -> Spec {
    Spec {
        table: "d1_migrations".into(),
        columns: vec![
            ("id".into(), Scalar::Integer),
            ("name".into(), Scalar::Text),
            ("applied_at".into(), Scalar::Text),
        ],
        key: vec!["id".into()],
        sequence: true,
    }
}

fn snapshot(connection: &Connection) -> String {
    let dump = |sql: &str| -> Vec<String> {
        let mut statement = connection.prepare(sql).unwrap();
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    [
        dump("SELECT type || ' ' || name FROM sqlite_schema ORDER BY name"),
        dump("SELECT id || ' ' || name || ' ' || applied_at FROM d1_migrations ORDER BY id"),
        dump("SELECT name || ' ' || seq FROM sqlite_sequence"),
        dump("SELECT 'c' || id || ' ' || p FROM cascade_child ORDER BY id"),
        dump("SELECT 'n' || id || ' ' || coalesce(p, 'null') FROM null_child ORDER BY id"),
    ]
    .concat()
    .join("\n")
}

/// Analyze `file` on a shadow of the live schema, then run it as a batch
/// with every cascade child preserved except `allowed`.
fn apply(connection: &Connection, file: &str, allowed: &[&str]) -> bool {
    apply_files(connection, &[("0002_next.sql", file)], allowed)
}

fn preserved(cascades: &[CascadePair], allowed: &[&str]) -> Vec<Preserved> {
    let mut preserved: Vec<Preserved> = vec![];
    for pair in cascades {
        if allowed.contains(&pair.child.as_str()) {
            continue;
        }
        let columns = match pair.action {
            Action::Cascade => None,
            Action::SetNull => Some(
                pair.columns
                    .iter()
                    .map(|(column, _)| (column.clone(), None))
                    .collect(),
            ),
            Action::SetDefault => Some(pair.columns.clone()),
        };
        match preserved.iter_mut().find(|item| item.child == pair.child) {
            Some(item) => {
                if columns.is_none() {
                    item.columns = None;
                } else if let (Some(known), Some(more)) = (&mut item.columns, columns) {
                    known.extend(more);
                }
            }
            None => preserved.push(Preserved {
                child: pair.child.clone(),
                columns,
            }),
        }
    }
    preserved
}

/// [`apply`] for several files, which one batch runs in order.
fn apply_files(connection: &Connection, files: &[(&str, &str)], allowed: &[&str]) -> bool {
    let ledgers = vec!["d1_migrations".to_owned()];
    let live = observe(connection);
    let business = live.business(&ledgers);
    let mut shadow = Shadow::empty().unwrap();
    shadow.load(&business.objects).unwrap();
    let reports: Vec<_> = files
        .iter()
        .map(|(_, file)| shadow.apply(file.as_bytes(), &ledgers).unwrap())
        .collect();
    assert_eq!(reports[0].before, business);
    let left = &reports.last().unwrap().after;
    let spec = spec();
    let definition =
        ledger::admit(&spec, run(connection, &ledger::definition(&spec)).unwrap()).unwrap();
    let rows = run(connection, &[ledger::rows(&spec)])
        .unwrap()
        .pop()
        .unwrap();
    let observed = ledger::read(&spec, definition, rows).unwrap();
    let sequence: Option<i64> = connection
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'd1_migrations'",
            [],
            |row| row.get(0),
        )
        .ok();
    let max: Option<i64> = connection
        .query_row("SELECT max(id) FROM d1_migrations", [], |row| row.get(0))
        .unwrap();
    let sequence_text = sequence.map(|value| value.to_string());
    let recorded = Recorded {
        spec: &spec,
        key: "id",
        name_column: "name",
        before: &observed.canonical,
        sequence: sequence_text.as_deref(),
    };
    let first = external_file::next_id(max, sequence).unwrap();
    let recorded_files: Vec<_> = (files.iter().zip(&reports).zip(first..))
        .map(|(((name, _), report), id)| external_file::File {
            statements: (report.statements.iter())
                .map(|statement| FileStatement {
                    sql: &statement.sql,
                    releases_deferral: statement.kind == Kind::DeferForeignKeys(false),
                    checked: &statement.checked,
                })
                .collect(),
            checked: &report.checked,
            preserved: preserved(&report.cascades, allowed),
            id,
            name,
        })
        .collect();
    let ledger_objects: Vec<_> = live
        .objects
        .iter()
        .filter(|entry| entry.table == "d1_migrations")
        .cloned()
        .collect();
    let mut before = vec![catalog::business_unchanged(&business.objects, &ledgers, false).unwrap()];
    before.extend(external_file::before(&recorded).unwrap());
    let after = vec![
        catalog::business_unchanged(&left.objects, &ledgers, false).unwrap(),
        catalog::ledger_unchanged(&ledger_objects, "d1_migrations", false).unwrap(),
    ];
    let mut batch = vec![];
    for (condition, params) in before {
        batch.extend(migra_sqlite_schema::journal::check(&condition, params));
    }
    batch.extend(external_file::body(&recorded_files, &recorded, after).unwrap());
    // Only the files themselves read a preserved child; the watch triggers see
    // the rows they change.
    for statement in &batch {
        if (recorded_files.iter().flat_map(|file| &file.statements))
            .any(|file| file.sql == statement.sql)
            || statement.sql.contains(external_file::CASCADE_WATCH)
        {
            continue;
        }
        for item in recorded_files.iter().flat_map(|file| &file.preserved) {
            assert!(!statement.sql.contains(&item.child), "{}", statement.sql);
        }
    }
    atomic(connection, &batch)
}

const REBUILD: &str = "PRAGMA defer_foreign_keys = ON;
CREATE TABLE parent_new (id INTEGER PRIMARY KEY, label TEXT NOT NULL DEFAULT '');
INSERT INTO parent_new SELECT id, coalesce(label, '') FROM parent;
DROP TABLE parent;
ALTER TABLE parent_new RENAME TO parent;
PRAGMA defer_foreign_keys = OFF;";

#[test]
fn an_unprotected_rebuild_rolls_back_the_file_and_both_ledgers() {
    let File(_, ref connection) = database("unprotected");
    let before = snapshot(connection);
    assert!(!apply(connection, REBUILD, &[]));
    assert_eq!(snapshot(connection), before);
}

#[test]
fn a_backup_and_restore_rebuild_keeps_children_and_records_the_file() {
    let File(_, ref connection) = database("restored");
    let file = "CREATE TABLE cascade_backup AS SELECT * FROM cascade_child;
CREATE TABLE null_backup AS SELECT * FROM null_child;
PRAGMA defer_foreign_keys = ON;
CREATE TABLE parent_new (id INTEGER PRIMARY KEY, label TEXT NOT NULL DEFAULT '');
INSERT INTO parent_new SELECT id, coalesce(label, '') FROM parent;
DROP TABLE parent;
ALTER TABLE parent_new RENAME TO parent;
INSERT INTO cascade_child SELECT * FROM cascade_backup;
UPDATE null_child SET p = (SELECT p FROM null_backup WHERE null_backup.id = null_child.id);
DROP TABLE cascade_backup;
DROP TABLE null_backup;
PRAGMA defer_foreign_keys = OFF;";
    assert!(apply(connection, file, &[]));
    let after = snapshot(connection);
    assert!(after.contains("2 0002_next.sql "), "{after}");
    assert!(after.contains("d1_migrations 2"), "{after}");
    assert!(after.contains("c2 2") && after.contains("n1 1"), "{after}");
    assert!(!after.contains(external_file::CASCADE_WATCH), "{after}");
    // The default timestamp of the ledger, not one the batch chose.
    let stamp: String = connection
        .query_row(
            "SELECT applied_at FROM d1_migrations WHERE id = 2",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stamp.len(), 19, "{stamp}");
}

#[test]
fn allowed_children_leave_the_preservation_check() {
    let File(_, ref connection) = database("allowed");
    let before = snapshot(connection);
    // Allowing one child still fails on the other.
    assert!(!apply(connection, REBUILD, &["cascade_child"]));
    assert_eq!(snapshot(connection), before);
    assert!(apply(connection, REBUILD, &["cascade_child", "null_child"]));
    let after = snapshot(connection);
    assert!(!after.contains("c1 "), "{after}");
    assert!(after.contains("n1 null"), "{after}");
    assert!(after.contains("2 0002_next.sql "), "{after}");
}

#[test]
fn set_default_children_and_intended_row_changes_are_watched() {
    let File(_, ref connection) = database("default");
    connection
        .execute_batch(
            "INSERT INTO parent VALUES (0, 'none');
            CREATE TABLE default_child (id INTEGER PRIMARY KEY, p INTEGER NOT NULL DEFAULT 0 REFERENCES parent(id) ON DELETE SET DEFAULT);
            INSERT INTO default_child VALUES (1, 1), (2, 0);",
        )
        .unwrap();
    let before = snapshot(connection);
    let allowed = ["cascade_child", "null_child"];
    // Only the row referring to a dropped parent loses its reference.
    assert!(!apply(connection, REBUILD, &allowed));
    assert_eq!(snapshot(connection), before);
    let restored = |extra: &str| {
        format!(
            "CREATE TABLE default_backup AS SELECT * FROM default_child;
{REBUILD}
UPDATE default_child SET p = (SELECT p FROM default_backup WHERE default_backup.id = default_child.id);
DROP TABLE default_backup;
{extra}"
        )
    };
    // Removing a counted row on purpose fails as a smaller count did.
    assert!(!apply(
        connection,
        &restored("DELETE FROM default_child WHERE id = 1;"),
        &allowed
    ));
    assert_eq!(snapshot(connection), before);
    // Rows at the default are not counted; a counted row added and removed
    // again, or moved between parents, leaves the count as it was.
    let file = restored(
        "INSERT OR IGNORE INTO parent VALUES (0, 'none'), (5, 'e');
DELETE FROM default_child WHERE id = 2;
INSERT INTO default_child VALUES (3, 5);
UPDATE default_child SET p = 0 WHERE id = 3;
UPDATE default_child SET p = 5 WHERE id = 3;
DELETE FROM default_child WHERE id = 3;
INSERT INTO default_child VALUES (4, 0);",
    );
    assert!(apply(connection, &file, &allowed));
    let rows: String = connection
        .query_row(
            "SELECT group_concat(id || ':' || p, ' ') FROM (SELECT * FROM default_child ORDER BY id)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(rows, "1:1 4:0");
    assert!(!snapshot(connection).contains(external_file::CASCADE_WATCH));
}

#[test]
fn foreign_key_violations_fail_before_release_and_at_the_end() {
    let File(_, ref connection) = database("violations");
    let before = snapshot(connection);
    // The shadow holds no rows, so only the live rows show these. The first
    // file is consistent again at its end, but not where it ends deferral.
    for file in [
        "PRAGMA defer_foreign_keys = ON;\nUPDATE parent SET id = 9 WHERE id = 1;\nPRAGMA defer_foreign_keys = OFF;\nUPDATE parent SET id = 1 WHERE id = 9;",
        "PRAGMA defer_foreign_keys = ON;\nUPDATE parent SET id = 9 WHERE id = 1;",
    ] {
        assert!(!apply(connection, file, &[]), "{file}");
        assert_eq!(snapshot(connection), before);
    }
}

/// Rebuilds the parent and gives the children back what the drop took.
const RESTORED: &str = "PRAGMA defer_foreign_keys = ON;
CREATE TABLE cascade_backup AS SELECT * FROM cascade_child;
CREATE TABLE null_backup AS SELECT * FROM null_child;
CREATE TABLE parent_new (id INTEGER PRIMARY KEY, label TEXT NOT NULL DEFAULT '');
INSERT INTO parent_new SELECT id, coalesce(label, '') FROM parent;
DROP TABLE parent;
ALTER TABLE parent_new RENAME TO parent;
INSERT INTO cascade_child SELECT * FROM cascade_backup;
UPDATE null_child SET p = (SELECT p FROM null_backup WHERE null_backup.id = null_child.id);
DROP TABLE cascade_backup;
DROP TABLE null_backup;";

#[test]
fn several_files_leave_what_they_leave_one_at_a_time() {
    let files = [
        // It leaves the deferral on, which ends with its transaction.
        ("0002_rebuild.sql", RESTORED),
        (
            "0003_pets.sql",
            "CREATE TABLE pets (id INTEGER PRIMARY KEY, owner INTEGER REFERENCES parent(id) ON DELETE CASCADE);
INSERT INTO parent VALUES (7, 'g');
INSERT INTO pets VALUES (1, 7);",
        ),
        ("0004_index.sql", "CREATE INDEX pets_owner ON pets(owner);"),
        // Drops a parent that an earlier file of the batch made.
        (
            "0005_owners.sql",
            "CREATE TABLE pets_backup AS SELECT * FROM pets;
DROP TABLE pets;
CREATE TABLE pets (id INTEGER PRIMARY KEY, owner INTEGER REFERENCES parent(id) ON DELETE SET NULL);
INSERT INTO pets SELECT * FROM pets_backup;
DROP TABLE pets_backup;",
        ),
    ];
    let File(_, ref together) = database("together");
    assert!(apply_files(together, &files, &[]));
    let File(_, ref apart) = database("apart");
    for file in files {
        assert!(apply_files(apart, &[file], &[]), "{}", file.0);
    }
    for connection in [together, apart] {
        connection
            .execute("UPDATE d1_migrations SET applied_at = 'then'", [])
            .unwrap();
    }
    assert_eq!(snapshot(together), snapshot(apart));
    assert_eq!(observe(together), observe(apart));
    let left = snapshot(together);
    assert!(
        left.contains("5 0005_owners.sql ") && left.contains("d1_migrations 5"),
        "{left}"
    );
    assert!(!left.contains(external_file::CASCADE_WATCH), "{left}");
}

#[test]
fn no_file_of_a_batch_repairs_or_hides_what_an_earlier_one_left() {
    let File(_, ref connection) = database("range-refused");
    let before = snapshot(connection);
    let pets = (
        "0002_pets.sql",
        "CREATE TABLE pets (id INTEGER PRIMARY KEY, owner INTEGER REFERENCES parent(id));",
    );
    for files in [
        // A row without its parent, which the next file adds.
        [
            (
                "0003_early.sql",
                "PRAGMA defer_foreign_keys = ON;\nINSERT INTO pets VALUES (1, 9);",
            ),
            ("0004_late.sql", "INSERT INTO parent VALUES (9, 'i');"),
        ],
        // The deferral of one file does not reach into the next.
        [
            ("0003_defer.sql", "PRAGMA defer_foreign_keys = ON;"),
            (
                "0004_order.sql",
                "INSERT INTO pets VALUES (1, 9);\nINSERT INTO parent VALUES (9, 'i');",
            ),
        ],
        // The watched children are counted for each file.
        [
            ("0003_rebuild.sql", REBUILD),
            (
                "0004_refill.sql",
                "INSERT INTO cascade_child VALUES (1, 1), (2, 2);\nUPDATE null_child SET p = 1;",
            ),
        ],
        // A later failure takes the earlier files with it.
        [
            ("0003_fine.sql", "INSERT INTO pets VALUES (1, 1);"),
            ("0004_twice.sql", "INSERT INTO pets VALUES (1, 2);"),
        ],
    ] {
        let last = files[1].0;
        assert!(
            !apply_files(connection, &[&[pets][..], &files].concat(), &[]),
            "{last}"
        );
        assert_eq!(snapshot(connection), before, "{last}");
    }
}

#[test]
fn a_changed_ledger_or_sequence_fails_the_batch() {
    let File(_, ref connection) = database("raced");
    // A row another writer adds between planning and the batch.
    let ledgers = vec!["d1_migrations".to_owned()];
    let spec = spec();
    let definition =
        ledger::admit(&spec, run(connection, &ledger::definition(&spec)).unwrap()).unwrap();
    let rows = run(connection, &[ledger::rows(&spec)])
        .unwrap()
        .pop()
        .unwrap();
    let observed = ledger::read(&spec, definition, rows).unwrap();
    let recorded = Recorded {
        spec: &spec,
        key: "id",
        name_column: "name",
        before: &observed.canonical,
        sequence: Some("1"),
    };
    let file = external_file::File {
        statements: vec![],
        checked: &[],
        preserved: vec![],
        id: 2,
        name: "0002_next.sql",
    };
    connection
        .execute("INSERT INTO d1_migrations (name) VALUES ('other.sql')", [])
        .unwrap();
    let mut batch = vec![];
    for (condition, params) in external_file::before(&recorded).unwrap() {
        batch.extend(migra_sqlite_schema::journal::check(&condition, params));
    }
    batch.extend(external_file::body(&[file], &recorded, vec![]).unwrap());
    let before = snapshot(connection);
    assert!(!atomic(connection, &batch));
    assert_eq!(snapshot(connection), before);
    let _ = ledgers;
}

#[test]
fn the_next_id_follows_the_sequence() {
    assert_eq!(external_file::next_id(None, None), Some(1));
    assert_eq!(external_file::next_id(Some(3), Some(7)), Some(8));
    assert_eq!(external_file::next_id(Some(9), Some(2)), Some(10));
    assert_eq!(external_file::next_id(Some(i64::MAX), None), None);
}

/// Replay a Wrangler migration directory with the batches Migra sends and
/// compare every step with a record of Wrangler applying the same files on
/// local Workerd D1: schema, automatic indexes, ledger, sequences and
/// business rows, after each file and after the sample rows added between
/// files. `MIGRA_WRANGLER_BASELINE` names the record (`files_dir` and
/// `steps[{name, after, seeds, seeded}]`, each probe `{label, sql, rows}`).
/// A child is allowed to lose rows only where Wrangler lost them.
#[test]
#[ignore = "needs a Workerd record; set MIGRA_WRANGLER_BASELINE"]
fn a_wrangler_deployment_replays_like_wrangler() {
    let path = std::env::var("MIGRA_WRANGLER_BASELINE").expect("MIGRA_WRANGLER_BASELINE");
    let record: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let files = PathBuf::from(record["files_dir"].as_str().unwrap());
    let File(_, ref connection) = empty_database("replay");
    let version: String = connection
        .query_row("SELECT sqlite_version()", [], |row| row.get(0))
        .unwrap();
    println!(
        "sqlite {version}, workerd sqlite {}",
        record["workerd_sqlite"]
    );
    let probe = |probes: &Value| -> Vec<String> {
        let mut differences = vec![];
        for probe in probes.as_array().unwrap() {
            let label = probe["label"].as_str().unwrap();
            let mut statement = connection.prepare(probe["sql"].as_str().unwrap()).unwrap();
            let rows: Vec<Value> = statement
                .query_map([], |row| row.get::<_, Option<String>>(0))
                .unwrap()
                .map(|row| Value::from(row.unwrap()))
                .collect();
            if Value::Array(rows.clone()) != probe["rows"] {
                differences.push(format!(
                    "{label}: migra {rows:?} wrangler {}",
                    probe["rows"]
                ));
            }
        }
        differences
    };
    let counts = |probes: &Value| -> std::collections::BTreeMap<String, usize> {
        probes
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|probe| {
                let table = probe["label"].as_str()?.strip_prefix("rows:")?;
                Some((table.to_owned(), probe["rows"].as_array()?.len()))
            })
            .collect()
    };
    let mut before = std::collections::BTreeMap::new();
    let mut failures = vec![];
    for step in record["steps"].as_array().unwrap() {
        let name = step["name"].as_str().unwrap();
        let text = std::fs::read_to_string(files.join(name)).unwrap();
        let lost: Vec<String> = counts(&step["after"])
            .into_iter()
            .filter(|(table, rows)| before.get(table).is_some_and(|had| rows < had))
            .map(|(table, _)| table)
            .collect();
        let allowed: Vec<&str> = lost.iter().map(String::as_str).collect();
        let applied = apply_files(connection, &[(name, &text)], &allowed);
        println!("{name}: applied={applied} allowed={lost:?}");
        if !applied {
            failures.push(format!("{name}: refused"));
            break;
        }
        failures.extend(
            probe(&step["after"])
                .into_iter()
                .map(|d| format!("{name} after: {d}")),
        );
        for seed in step["seeds"].as_array().unwrap() {
            connection.execute_batch(seed.as_str().unwrap()).unwrap();
        }
        failures.extend(
            probe(&step["seeded"])
                .into_iter()
                .map(|d| format!("{name} seeded: {d}")),
        );
        before = counts(&step["seeded"]);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A file with foreign keys on, the Migra guard and an empty Wrangler ledger.
fn empty_database(name: &str) -> File {
    let path = std::env::temp_dir().join(format!(
        "migra-external-file-{name}-{}.sqlite",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(&format!(
            "PRAGMA foreign_keys = ON;
            CREATE TABLE _migra_guard (id INTEGER PRIMARY KEY CHECK(id = 1)) STRICT;
            {LEDGER}"
        ))
        .unwrap();
    File(path, connection)
}
