//! The body of an effect that runs one fixed migration file of an earlier
//! tool and records it in that tool's ledger, as one guarded batch.
//!
//! Every check fails the whole batch through the journal guard, so the file,
//! the ledgers and the Migra version roll back together.
use crate::{
    Failure, Statement,
    journal::check,
    ledger::{self, Spec},
};

/// The operation key the payload of such a file is registered under.
pub const OPERATION: &str = "sqlite.migration.file";
/// The table, and prefix of the triggers, that watch preserved children
/// while the file runs.
pub const CASCADE_WATCH: &str = "_migra_cascade_watch";

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn literal(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// One statement of the file, byte for byte. `releases_deferral` marks
/// `PRAGMA defer_foreign_keys = OFF`, before which pending foreign key
/// violations must already be gone from the `checked` tables.
pub struct FileStatement<'a> {
    pub sql: &'a str,
    pub releases_deferral: bool,
    pub checked: &'a [String],
}

/// That no foreign key of the `tables` is violated, reading those tables
/// only. No table needs no check.
fn no_violation(tables: &[String]) -> Result<Vec<Statement>, Failure> {
    if tables.is_empty() {
        return Ok(vec![]);
    }
    let names = serde_json::to_string(tables).map_err(|_| Failure::BeforeDispatch)?;
    Ok(check(
        "NOT EXISTS (SELECT 1 FROM json_each(?) AS t, pragma_foreign_key_check(t.value))",
        vec![names],
    )
    .into())
}

/// Rows of `child` a dropped parent could delete or change: every row for
/// `ON DELETE CASCADE`, else the rows whose key columns are neither null
/// (`SET NULL`) nor their default (`SET DEFAULT`). Their number must be the
/// same after the file.
///
/// Triggers on the child keep the net change of that number while the file
/// runs, so the check reads only the rows the file changes, never the whole
/// child table.
pub struct Preserved {
    pub child: String,
    /// `None` counts every row; otherwise `(column, default)` pairs whose
    /// value a `SET NULL` (default `None`) or `SET DEFAULT` would replace.
    pub columns: Option<Vec<(String, Option<String>)>>,
}

impl Preserved {
    /// Whether the `row` (`old` or `new`) is counted, if not every row is.
    fn counted(&self, row: &str) -> Option<String> {
        let columns = self.columns.as_ref()?;
        let changed: Vec<_> = columns
            .iter()
            .map(|(column, default)| match default {
                None => format!("{row}.{} IS NOT NULL", quoted(column)),
                Some(default) => format!("{row}.{} IS NOT ({default})", quoted(column)),
            })
            .collect();
        Some(format!("({})", changed.join(" OR ")))
    }

    fn triggers(&self, index: usize) -> Vec<(String, String)> {
        let child = quoted(&self.child);
        let step = |delta: &str| {
            format!(
                "BEGIN UPDATE {CASCADE_WATCH} SET n = n {delta} WHERE child = {}; END",
                literal(&self.child)
            )
        };
        let when = |row| {
            self.counted(row)
                .map(|condition| format!(" WHEN {condition}"))
                .unwrap_or_default()
        };
        let name = |kind| format!("{CASCADE_WATCH}_{index}_{kind}");
        let mut triggers = vec![
            (
                name("d"),
                format!("AFTER DELETE ON {child}{} {}", when("old"), step("- 1")),
            ),
            (
                name("i"),
                format!("AFTER INSERT ON {child}{} {}", when("new"), step("+ 1")),
            ),
        ];
        if let (Some(columns), Some(old), Some(new)) =
            (&self.columns, self.counted("old"), self.counted("new"))
        {
            let columns: Vec<_> = columns.iter().map(|(column, _)| quoted(column)).collect();
            triggers.push((
                name("u"),
                format!(
                    "AFTER UPDATE OF {} ON {child} WHEN {old} <> {new} {}",
                    columns.join(", "),
                    step(&format!("+ CASE WHEN {new} THEN 1 ELSE -1 END"))
                ),
            ));
        }
        triggers
    }
}

/// The ledger row the file is recorded with. `before` holds the canonical
/// rows read when the plan was made, and `sequence` the ledger's
/// `sqlite_sequence` value then.
pub struct Recorded<'a> {
    pub spec: &'a Spec,
    pub key: &'a str,
    pub name_column: &'a str,
    pub before: &'a [String],
    pub sequence: Option<&'a str>,
    pub next_id: i64,
    pub name: &'a str,
}

/// The `sqlite_sequence` value of `table`, or no row for `None`.
pub fn sequence_is(table: &str, value: Option<&str>) -> (String, Vec<String>) {
    match value {
        None => (
            "NOT EXISTS (SELECT 1 FROM main.sqlite_sequence WHERE name = ?)".into(),
            vec![table.into()],
        ),
        Some(value) => (
            "EXISTS (SELECT 1 FROM main.sqlite_sequence WHERE name = ? AND typeof(seq) = 'integer' AND seq = CAST(? AS INTEGER))".into(),
            vec![table.into(), value.into()],
        ),
    }
}

/// What must hold before the file runs: the ledger rows and sequence.
pub fn before(recorded: &Recorded<'_>) -> Result<Vec<(String, Vec<String>)>, Failure> {
    Ok(vec![
        ledger::unchanged(recorded.spec, recorded.before)?,
        sequence_is(&recorded.spec.table, recorded.sequence),
    ])
}

/// The guarded statements between the fence and the version update:
/// the watch of preserved children, the file with foreign key checks, their
/// unchanged counts, the ledger row,
/// and `after`, the post-file schema conditions.
pub fn body(
    statements: &[FileStatement<'_>],
    checked: &[String],
    preserved: &[Preserved],
    recorded: &Recorded<'_>,
    after: Vec<(String, Vec<String>)>,
) -> Result<Vec<Statement>, Failure> {
    let mut batch = vec![];
    // D1 refuses TEMP objects; the watch lives in `main` only inside the batch.
    let triggers: Vec<_> = preserved
        .iter()
        .enumerate()
        .flat_map(|(index, item)| item.triggers(index))
        .collect();
    if !preserved.is_empty() {
        batch.push(Statement::sql(format!(
            "CREATE TABLE {CASCADE_WATCH} (child TEXT PRIMARY KEY, n INTEGER NOT NULL) STRICT"
        )));
        for item in preserved {
            batch.push(Statement::new(
                format!("INSERT INTO {CASCADE_WATCH} (child, n) VALUES (?, 0)"),
                vec![item.child.clone()],
            ));
        }
        for (name, body) in &triggers {
            batch.push(Statement::sql(format!("CREATE TRIGGER {name} {body}")));
        }
    }
    for statement in statements {
        if statement.releases_deferral {
            batch.extend(no_violation(statement.checked)?);
        }
        batch.push(Statement::sql(statement.sql));
    }
    batch.extend(no_violation(checked)?);
    for item in preserved {
        batch.extend(check(
            &format!("EXISTS (SELECT 1 FROM {CASCADE_WATCH} WHERE child = ? AND n = 0)"),
            vec![item.child.clone()],
        ));
    }
    for (name, _) in &triggers {
        batch.push(Statement::sql(format!("DROP TRIGGER {name}")));
    }
    if !preserved.is_empty() {
        batch.push(Statement::sql(format!("DROP TABLE {CASCADE_WATCH}")));
    }
    let table = quoted(&recorded.spec.table);
    let (key, name) = (quoted(recorded.key), quoted(recorded.name_column));
    batch.push(Statement::new(
        format!("INSERT INTO main.{table} ({name}) VALUES (?)"),
        vec![recorded.name.into()],
    ));
    batch.extend(check(
        &format!(
            "EXISTS (SELECT 1 FROM main.{table} WHERE {key} = CAST(? AS INTEGER) AND {name} = ?)"
        ),
        vec![recorded.next_id.to_string(), recorded.name.into()],
    ));
    let (condition, params) = ledger::unchanged_except(
        recorded.spec,
        recorded.before,
        recorded.key,
        recorded.next_id,
    )?;
    batch.extend(check(&condition, params));
    let (condition, params) =
        sequence_is(&recorded.spec.table, Some(&recorded.next_id.to_string()));
    batch.extend(check(&condition, params));
    for (condition, params) in after {
        batch.extend(check(&condition, params));
    }
    Ok(batch)
}

/// The id SQLite gives the next row of an `AUTOINCREMENT` table.
pub fn next_id(max_id: Option<i64>, sequence: Option<i64>) -> Option<i64> {
    max_id
        .unwrap_or(0)
        .max(sequence.unwrap_or(0))
        .checked_add(1)
}
