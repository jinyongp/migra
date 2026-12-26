//! Raw observation and comparison of an external history table in `main`.
//!
//! Every name is bound or quoted from the request, never read from a catalog
//! column, so the same statements pass the D1 authorizer. Cells keep their
//! storage class: text compares with `BINARY`, integers as exact decimal text
//! and blobs as lowercase hex, with null kept apart from all three.
use crate::{Failure, Row, Statement};
use serde::Deserialize;
use serde_json::Value;

/// Rows read from one ledger. One more row distinguishes truncation.
pub const MAX_ROWS: usize = 10_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scalar {
    Integer,
    Text,
    Blob,
    /// Integer or text cells; each keeps its own storage class.
    IntegerOrText,
}

impl Scalar {
    fn cell(self, storage: &str, value: String) -> Option<Cell> {
        match (self, storage) {
            (Self::Integer | Self::IntegerOrText, "integer") => Some(Cell::Integer(value)),
            (Self::Text | Self::IntegerOrText, "text") => Some(Cell::Text(value)),
            (Self::Blob, "blob") => Some(Cell::Blob(value)),
            _ => None,
        }
    }
}

/// The location and columns a history reader asks for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Spec {
    pub table: String,
    pub columns: Vec<(String, Scalar)>,
    pub key: Vec<String>,
    /// Also read the table's `sqlite_sequence` value when it is an
    /// `AUTOINCREMENT` table.
    pub sequence: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Cell {
    Null,
    Integer(String),
    Text(String),
    Blob(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Column {
    pub name: String,
    pub declared_type: String,
    pub not_null: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Definition {
    /// The table name as `sqlite_schema` spells it.
    pub table: String,
    pub sql: String,
    pub strict: bool,
    pub without_rowid: bool,
    pub columns: Vec<Column>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Observed {
    pub definition: Definition,
    pub rows: Vec<Vec<Cell>>,
    /// Each row in the spelling [`unchanged`] compares, in key order.
    pub canonical: Vec<String>,
    /// `sqlite_sequence.seq` as decimal text when [`Spec::sequence`] asked
    /// for it: `Some(None)` when the table has no sequence row yet.
    pub sequence: Option<Option<String>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Missing,
    /// A view, virtual or shadow table.
    NotPlainTable,
    /// A requested column is absent, generated or hidden, or a key column
    /// is not requested.
    Column,
    /// A stored value has another storage class than the request.
    ColumnType,
    NullKey,
    DuplicateKey,
    Truncated,
    Invalid,
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// First batch: the table kind, its columns and its definition.
pub fn definition(spec: &Spec) -> Vec<Statement> {
    let name = || vec![spec.table.clone()];
    vec![
        Statement::new(
            "SELECT name, type, wr, strict FROM pragma_table_list WHERE schema = 'main' AND name = ? COLLATE NOCASE",
            name(),
        ),
        Statement::new(
            "SELECT cid, name, type AS declared_type, \"notnull\" AS not_null, hidden FROM pragma_table_xinfo(?, 'main') ORDER BY cid",
            name(),
        ),
        Statement::new(
            "SELECT sql FROM main.sqlite_schema WHERE type = 'table' AND name = ? COLLATE NOCASE",
            name(),
        ),
    ]
}

#[derive(Deserialize)]
struct TableRow {
    name: String,
    r#type: String,
    wr: i64,
    strict: i64,
}

#[derive(Deserialize)]
struct ColumnRow {
    name: String,
    declared_type: String,
    not_null: i64,
    hidden: i64,
}

fn decode<T: serde::de::DeserializeOwned>(rows: Vec<Row>) -> Result<Vec<T>, Refusal> {
    rows.into_iter()
        .map(|row| {
            serde_json::from_value(Value::Object(row.into_iter().collect()))
                .map_err(|_| Refusal::Invalid)
        })
        .collect()
}

/// Check the first batch and keep the requested columns in request order.
pub fn admit(spec: &Spec, result: Vec<Vec<Row>>) -> Result<Definition, Refusal> {
    let [table, columns, sql]: [Vec<Row>; 3] = result.try_into().map_err(|_| Refusal::Invalid)?;
    let table: Vec<TableRow> = decode(table)?;
    let [table] = <[TableRow; 1]>::try_from(table).map_err(|_| Refusal::Missing)?;
    if table.r#type != "table" {
        return Err(Refusal::NotPlainTable);
    }
    let available: Vec<ColumnRow> = decode(columns)?;
    let columns = spec
        .columns
        .iter()
        .map(|(name, _)| {
            available
                .iter()
                .find(|column| column.name.eq_ignore_ascii_case(name) && column.hidden == 0)
                .map(|column| Column {
                    name: column.name.clone(),
                    declared_type: column.declared_type.clone(),
                    not_null: column.not_null != 0,
                })
                .ok_or(Refusal::Column)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if spec.key.is_empty()
        || !spec.key.iter().all(|key| {
            spec.columns
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case(key))
        })
    {
        return Err(Refusal::Column);
    }
    let [sql] = <[Row; 1]>::try_from(sql).map_err(|_| Refusal::Missing)?;
    let Some(Value::String(sql)) = sql.get("sql") else {
        return Err(Refusal::Invalid);
    };
    Ok(Definition {
        table: table.name,
        sql: sql.clone(),
        strict: table.strict != 0,
        without_rowid: table.wr != 0,
        columns,
    })
}

fn row_expression(spec: &Spec) -> String {
    let cells: Vec<_> = spec
        .columns
        .iter()
        .map(|(name, _)| {
            let column = quoted(name);
            format!(
                "typeof({column}), CASE typeof({column}) WHEN 'blob' THEN lower(hex({column})) WHEN 'null' THEN NULL ELSE CAST({column} AS TEXT) END"
            )
        })
        .collect();
    format!("json_array({})", cells.join(", "))
}

/// Second batch: every row in key order.
pub fn rows(spec: &Spec) -> Statement {
    let order: Vec<_> = spec
        .key
        .iter()
        .map(|key| format!("{} COLLATE BINARY", quoted(key)))
        .collect();
    Statement::sql(format!(
        "SELECT {} AS \"row\" FROM main.{} ORDER BY {} LIMIT {}",
        row_expression(spec),
        quoted(&spec.table),
        order.join(", "),
        MAX_ROWS + 1
    ))
}

/// Decode the rows, refusing a storage class mismatch, a null or duplicate key.
pub fn read(spec: &Spec, definition: Definition, rows: Vec<Row>) -> Result<Observed, Refusal> {
    if rows.len() > MAX_ROWS {
        return Err(Refusal::Truncated);
    }
    let keys: Vec<usize> = spec
        .key
        .iter()
        .filter_map(|key| {
            spec.columns
                .iter()
                .position(|(name, _)| name.eq_ignore_ascii_case(key))
        })
        .collect();
    let mut decoded = Vec::with_capacity(rows.len());
    let mut canonical = Vec::with_capacity(rows.len());
    let mut previous: Option<Vec<Cell>> = None;
    for mut row in rows {
        let Some(Value::String(text)) = row.remove("row") else {
            return Err(Refusal::Invalid);
        };
        let Ok(Value::Array(cells)) = serde_json::from_str::<Value>(&text) else {
            return Err(Refusal::Invalid);
        };
        if cells.len() != spec.columns.len() * 2 {
            return Err(Refusal::Invalid);
        }
        let values = cells
            .chunks(2)
            .zip(&spec.columns)
            .map(|(pair, (_, scalar))| match (&pair[0], &pair[1]) {
                (Value::String(storage), Value::Null) if storage == "null" => Ok(Cell::Null),
                (Value::String(storage), Value::String(value)) => scalar
                    .cell(storage, value.clone())
                    .ok_or(Refusal::ColumnType),
                (Value::String(_), _) => Err(Refusal::ColumnType),
                _ => Err(Refusal::Invalid),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let key: Vec<_> = keys.iter().map(|&i| values[i].clone()).collect();
        if key.contains(&Cell::Null) {
            return Err(Refusal::NullKey);
        }
        if previous.as_ref() == Some(&key) {
            return Err(Refusal::DuplicateKey);
        }
        previous = Some(key);
        decoded.push(values);
        canonical.push(text);
    }
    Ok(Observed {
        definition,
        rows: decoded,
        canonical,
        sequence: None,
    })
}

/// `sqlite_sequence` exists once an `AUTOINCREMENT` table was created, so
/// only such a table's value is read.
pub fn autoincrement(definition: &Definition) -> bool {
    definition
        .sql
        .to_ascii_uppercase()
        .contains("AUTOINCREMENT")
}

/// The sequence value of the table `sqlite_schema` spells as `table`.
pub fn sequence(table: &str) -> Statement {
    Statement::new(
        "SELECT CAST(seq AS TEXT) AS seq, typeof(seq) AS storage FROM main.sqlite_sequence WHERE name = ?",
        vec![table.to_owned()],
    )
}

/// Decode [`sequence`]: no row, or one integer.
pub fn read_sequence(rows: Vec<Row>) -> Result<Option<String>, Refusal> {
    match <[Row; 1]>::try_from(rows) {
        Err(rows) if rows.is_empty() => Ok(None),
        Err(_) => Err(Refusal::Invalid),
        Ok([row]) => match (row.get("seq"), row.get("storage")) {
            (Some(Value::String(seq)), Some(Value::String(storage))) if storage == "integer" => {
                Ok(Some(seq.clone()))
            }
            _ => Err(Refusal::Invalid),
        },
    }
}

/// A condition that holds only while the table holds exactly `canonical`
/// rows, counting repeats, compared in both directions.
pub fn unchanged(spec: &Spec, canonical: &[String]) -> Result<(String, Vec<String>), Failure> {
    compared(spec, canonical, "")
}

/// [`unchanged`] for every row whose integer `key` is none of `except`: the
/// rows that inserts at `except` must leave as they were.
pub fn unchanged_except(
    spec: &Spec,
    canonical: &[String],
    key: &str,
    except: &[i64],
) -> Result<(String, Vec<String>), Failure> {
    let except: Vec<_> = except.iter().map(i64::to_string).collect();
    compared(
        spec,
        canonical,
        &format!(" WHERE {} NOT IN ({})", quoted(key), except.join(", ")),
    )
}

fn compared(
    spec: &Spec,
    canonical: &[String],
    filter: &str,
) -> Result<(String, Vec<String>), Failure> {
    let (fixed, params) = crate::json_rows("fixed", "r", "value", canonical)?;
    let live = format!(
        "SELECT r, count(*) FROM (SELECT {} AS r FROM main.{}{filter}) GROUP BY r",
        row_expression(spec),
        quoted(&spec.table)
    );
    let grouped = "SELECT r, count(*) FROM fixed GROUP BY r";
    Ok((
        format!(
            "NOT EXISTS ({fixed} SELECT 1 FROM ({live} EXCEPT {grouped}) UNION ALL SELECT 1 FROM ({grouped} EXCEPT {live}))"
        ),
        params,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> Spec {
        Spec {
            table: "d1_migrations".into(),
            columns: vec![
                ("id".into(), Scalar::Integer),
                ("name".into(), Scalar::Text),
            ],
            key: vec!["id".into()],
            sequence: false,
        }
    }

    fn row(text: &str) -> Row {
        Row::from([("row".to_owned(), Value::String(text.into()))])
    }

    fn definition() -> Definition {
        Definition {
            table: "d1_migrations".into(),
            sql: "CREATE TABLE d1_migrations (id INTEGER PRIMARY KEY, name TEXT)".into(),
            strict: false,
            without_rowid: false,
            columns: vec![],
        }
    }

    #[test]
    fn reads_cells_and_refuses_bad_keys() {
        let observed = read(
            &spec(),
            definition(),
            vec![
                row(r#"["integer","1","text","a.sql"]"#),
                row(r#"["integer","2","null",null]"#),
            ],
        )
        .unwrap();
        assert_eq!(
            observed.rows,
            [
                vec![Cell::Integer("1".into()), Cell::Text("a.sql".into())],
                vec![Cell::Integer("2".into()), Cell::Null],
            ]
        );
        let refused = |rows: Vec<Row>| read(&spec(), definition(), rows).unwrap_err();
        assert_eq!(
            refused(vec![row(r#"["null",null,"text","a"]"#)]),
            Refusal::NullKey
        );
        assert_eq!(
            refused(vec![
                row(r#"["integer","1","text","a"]"#),
                row(r#"["integer","1","text","b"]"#)
            ]),
            Refusal::DuplicateKey
        );
        assert_eq!(
            refused(vec![row(r#"["text","1","text","a"]"#)]),
            Refusal::ColumnType
        );
        assert_eq!(
            refused(vec![row(r#"["integer","1","real","1.5"]"#)]),
            Refusal::ColumnType
        );
        let mut either = spec();
        either.columns[0].1 = Scalar::IntegerOrText;
        let observed = read(
            &either,
            definition(),
            vec![
                row(r#"["integer","1","text","a"]"#),
                row(r#"["text","b","text","b"]"#),
            ],
        )
        .unwrap();
        assert_eq!(observed.rows[0][0], Cell::Integer("1".into()));
        assert_eq!(observed.rows[1][0], Cell::Text("b".into()));
        assert_eq!(
            read(
                &either,
                definition(),
                vec![row(r#"["blob","00","text","a"]"#)]
            )
            .unwrap_err(),
            Refusal::ColumnType
        );
    }

    #[test]
    fn statements_quote_requested_names() {
        let mut spec = spec();
        spec.table = "odd\"name".into();
        assert!(rows(&spec).sql.contains("main.\"odd\"\"name\""));
        let (condition, params) = unchanged(&spec, &["[]".into()]).unwrap();
        assert_eq!(condition.matches('?').count(), params.len());
    }
}
