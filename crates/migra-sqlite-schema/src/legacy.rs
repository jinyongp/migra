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
pub const CASCADE_GUARD: &str = "_migra_cascade_guard";

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// One statement of the file, byte for byte. `releases_deferral` marks
/// `PRAGMA defer_foreign_keys = OFF`, before which pending foreign key
/// violations must already be gone.
pub struct FileStatement<'a> {
    pub sql: &'a str,
    pub releases_deferral: bool,
}

/// Rows of `child` a dropped parent could delete or change: every row for
/// `ON DELETE CASCADE`, else the rows whose key columns are neither null
/// (`SET NULL`) nor their default (`SET DEFAULT`). Their number must be the
/// same after the file.
pub struct Preserved {
    pub child: String,
    /// `None` counts every row; otherwise `(column, default)` pairs whose
    /// value a `SET NULL` (default `None`) or `SET DEFAULT` would replace.
    pub columns: Option<Vec<(String, Option<String>)>>,
}

impl Preserved {
    fn count(&self) -> String {
        let filter = match &self.columns {
            None => String::new(),
            Some(columns) => {
                let changed: Vec<_> = columns
                    .iter()
                    .map(|(column, default)| match default {
                        None => format!("{} IS NOT NULL", quoted(column)),
                        Some(default) => format!("{} IS NOT ({default})", quoted(column)),
                    })
                    .collect();
                format!(" WHERE {}", changed.join(" OR "))
            }
        };
        format!("SELECT count(*) FROM main.{}{filter}", quoted(&self.child))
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
/// preserved row counts, the file with foreign key checks, the ledger row,
/// and `after`, the post-file schema conditions.
pub fn body(
    statements: &[FileStatement<'_>],
    preserved: &[Preserved],
    recorded: &Recorded<'_>,
    after: Vec<(String, Vec<String>)>,
) -> Result<Vec<Statement>, Failure> {
    const NO_VIOLATION: &str = "NOT EXISTS (SELECT 1 FROM pragma_foreign_key_check)";
    let mut batch = vec![];
    if !preserved.is_empty() {
        batch.push(Statement::sql(format!(
            "CREATE TABLE {CASCADE_GUARD} (child TEXT PRIMARY KEY, n INTEGER NOT NULL) STRICT"
        )));
        for item in preserved {
            batch.push(Statement::new(
                format!(
                    "INSERT INTO {CASCADE_GUARD} (child, n) VALUES (?, ({}))",
                    item.count()
                ),
                vec![item.child.clone()],
            ));
        }
    }
    for statement in statements {
        if statement.releases_deferral {
            batch.extend(check(NO_VIOLATION, vec![]));
        }
        batch.push(Statement::sql(statement.sql));
    }
    batch.extend(check(NO_VIOLATION, vec![]));
    for item in preserved {
        batch.extend(check(
            &format!(
                "EXISTS (SELECT 1 FROM {CASCADE_GUARD} WHERE child = ? AND n = ({}))",
                item.count()
            ),
            vec![item.child.clone()],
        ));
    }
    if !preserved.is_empty() {
        batch.push(Statement::sql(format!("DROP TABLE {CASCADE_GUARD}")));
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
