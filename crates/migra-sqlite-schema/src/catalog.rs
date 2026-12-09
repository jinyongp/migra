//! Business schema evidence of an existing SQLite or D1 database.
//!
//! Reads come in two batches so D1 can run them too: its authorizer refuses a
//! pragma table function whose argument comes from a catalog column, but
//! accepts names bound as JSON. The second batch reads `sqlite_schema` again;
//! a different answer means a concurrent schema change.
use crate::{Failure, Row, Statement};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const FORMAT_REVISION: u32 = 1;
/// Objects read in one observation. One more row distinguishes truncation.
pub const MAX_OBJECTS: usize = 10_000;

/// One `main.sqlite_schema` row without `rootpage`.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub kind: String,
    pub name: String,
    pub table: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Column {
    pub table: String,
    pub cid: i64,
    pub name: String,
    pub declared_type: String,
    pub not_null: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    pub primary_key: i64,
    pub hidden: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IndexColumn {
    pub seqno: i64,
    pub cid: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub descending: bool,
    pub collation: String,
    pub key: bool,
}

/// Index definition seen from its table. Engine-made indexes (`origin` `u`
/// or `pk`) have no SQL and keep their definition here.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Index {
    pub table: String,
    pub name: String,
    pub unique: bool,
    pub origin: String,
    pub partial: bool,
    pub columns: Vec<IndexColumn>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ForeignKey {
    pub table: String,
    pub id: i64,
    pub seq: i64,
    pub parent: String,
    pub from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    pub on_update: String,
    pub on_delete: String,
    pub r#match: String,
}

/// Schema evidence. `objects` holds every object outside the engine and Migra
/// namespaces, ledgers included; `business` drops the adopted ledgers.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub format_revision: u32,
    pub objects: Vec<Entry>,
    pub columns: Vec<Column>,
    pub indexes: Vec<Index>,
    pub foreign_keys: Vec<ForeignKey>,
    /// Objects the profile cannot rebuild or compare, such as virtual tables.
    pub unsupported: Vec<Entry>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatalogFailure {
    /// More than [`MAX_OBJECTS`] objects.
    Truncated,
    /// `sqlite_schema` changed between the two reads.
    Changed,
    Invalid,
}

fn folded_prefix(name: &str, prefix: &str) -> bool {
    name.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn internal(name: &str, d1: bool) -> bool {
    folded_prefix(name, "sqlite_") || folded_prefix(name, "_migra_") || (d1 && name == "_cf_KV")
}

/// Whether an object belongs to the adoptable schema. Engine-made indexes of
/// an adoptable table stay; [`SCOPE_SQL`] is the same rule in SQL.
pub fn in_scope(entry: &Entry, d1: bool) -> bool {
    !internal(&entry.table, d1)
        && (!internal(&entry.name, d1)
            || entry.kind == "index"
                && entry.sql.is_none()
                && entry.name.starts_with("sqlite_autoindex_"))
}

const SCOPE_SQL: &str = "substr(lower(tbl_name), 1, 7) NOT IN ('sqlite_', '_migra_') AND (substr(lower(name), 1, 7) NOT IN ('sqlite_', '_migra_') OR (type = 'index' AND sql IS NULL AND name GLOB 'sqlite_autoindex_*')) AND NOT (? = 'd1' AND (name = '_cf_KV' OR tbl_name = '_cf_KV'))";

fn virtual_table(entry: &Entry) -> bool {
    entry.kind == "table"
        && entry.sql.as_deref().is_some_and(|sql| {
            let mut words = sql.split_ascii_whitespace();
            words
                .next()
                .is_some_and(|w| w.eq_ignore_ascii_case("create"))
                && words
                    .next()
                    .is_some_and(|w| w.eq_ignore_ascii_case("virtual"))
        })
}

/// First batch: the schema table.
pub fn objects() -> Statement {
    Statement::sql(format!(
        "SELECT type AS kind, name, tbl_name AS \"table\", sql FROM main.sqlite_schema ORDER BY type, name LIMIT {}",
        MAX_OBJECTS + 1
    ))
}

fn entries(rows: Vec<Row>) -> Result<Vec<Entry>, CatalogFailure> {
    if rows.len() > MAX_OBJECTS {
        return Err(CatalogFailure::Truncated);
    }
    rows.into_iter()
        .map(|mut row| {
            if row.get("sql") == Some(&Value::Null) {
                row.remove("sql");
            }
            serde_json::from_value(Value::Object(row.into_iter().collect()))
                .map_err(|_| CatalogFailure::Invalid)
        })
        .collect()
}

/// Second batch for the rows of [`objects`]: column, index and foreign key
/// definitions, then the schema table again.
pub fn details(first: Vec<Row>, d1: bool) -> Result<(Vec<Entry>, Vec<Statement>), CatalogFailure> {
    let entries = entries(first)?;
    let scoped: Vec<_> = entries
        .iter()
        .filter(|entry| in_scope(entry, d1) && !virtual_table(entry))
        .collect();
    let names = |kind: &str| {
        serde_json::to_string(
            &scoped
                .iter()
                .filter(|entry| entry.kind == kind)
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
        )
        .map_err(|_| CatalogFailure::Invalid)
    };
    let (tables, indexes) = (names("table")?, names("index")?);
    let batch = vec![
        Statement::new(
            "SELECT t.value AS \"table\", x.cid, x.name, x.type AS declared_type, x.\"notnull\" AS not_null, x.dflt_value AS \"default\", x.pk AS primary_key, x.hidden FROM json_each(?) t, pragma_table_xinfo(t.value, 'main') x ORDER BY t.key, x.cid",
            vec![tables.clone()],
        ),
        Statement::new(
            "SELECT t.value AS \"table\", x.name, x.\"unique\", x.origin, x.partial FROM json_each(?) t, pragma_index_list(t.value, 'main') x ORDER BY t.key, x.name",
            vec![tables.clone()],
        ),
        Statement::new(
            "SELECT i.value AS \"index\", x.seqno, x.cid, x.name, x.\"desc\" AS descending, x.coll AS collation, x.\"key\" FROM json_each(?) i, pragma_index_xinfo(i.value, 'main') x ORDER BY i.key, x.seqno",
            vec![indexes],
        ),
        Statement::new(
            "SELECT t.value AS \"table\", x.id, x.seq, x.\"table\" AS parent, x.\"from\", x.\"to\", x.on_update, x.on_delete, x.\"match\" FROM json_each(?) t, pragma_foreign_key_list(t.value, 'main') x ORDER BY t.key, x.id, x.seq",
            vec![tables],
        ),
        objects(),
    ];
    Ok((entries, batch))
}

fn decode<T: serde::de::DeserializeOwned>(rows: Vec<Row>) -> Result<Vec<T>, CatalogFailure> {
    rows.into_iter()
        .map(|row| {
            let object = row
                .into_iter()
                .filter(|(_, value)| !value.is_null())
                .map(|(key, value)| match key.as_str() {
                    "not_null" | "unique" | "partial" | "descending" | "key" => {
                        (key, Value::Bool(value.as_i64().is_some_and(|v| v != 0)))
                    }
                    _ => (key, value),
                })
                .collect();
            serde_json::from_value(Value::Object(object)).map_err(|_| CatalogFailure::Invalid)
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexRow {
    index: String,
    seqno: i64,
    cid: i64,
    name: Option<String>,
    descending: bool,
    collation: String,
    key: bool,
}

#[derive(Deserialize)]
struct IndexHead {
    table: String,
    name: String,
    unique: bool,
    origin: String,
    partial: bool,
}

/// Build the evidence from the first entries and the second batch result.
pub fn assemble(
    first: Vec<Entry>,
    second: Vec<Vec<Row>>,
    d1: bool,
) -> Result<Catalog, CatalogFailure> {
    let [columns, heads, index_columns, foreign_keys, again]: [Vec<Row>; 5] =
        second.try_into().map_err(|_| CatalogFailure::Invalid)?;
    if entries(again)? != first {
        return Err(CatalogFailure::Changed);
    }
    let columns: Vec<Column> = decode(columns)?;
    let heads: Vec<IndexHead> = decode(heads)?;
    let mut index_columns: Vec<IndexRow> = decode(index_columns)?;
    let indexes = heads
        .into_iter()
        .map(|head| Index {
            columns: index_columns
                .extract_if(.., |row| row.index == head.name)
                .map(|row| IndexColumn {
                    seqno: row.seqno,
                    cid: row.cid,
                    name: row.name,
                    descending: row.descending,
                    collation: row.collation,
                    key: row.key,
                })
                .collect(),
            table: head.table,
            name: head.name,
            unique: head.unique,
            origin: head.origin,
            partial: head.partial,
        })
        .collect();
    let (unsupported, objects) = first
        .into_iter()
        .filter(|entry| in_scope(entry, d1))
        .partition(virtual_table);
    Ok(Catalog {
        format_revision: FORMAT_REVISION,
        objects,
        columns,
        indexes,
        foreign_keys: decode(foreign_keys)?,
        unsupported,
    })
}

fn folded(names: &[String]) -> Vec<String> {
    names.iter().map(|name| name.to_ascii_lowercase()).collect()
}

impl Catalog {
    /// The business schema: everything except the named ledger tables and the
    /// objects attached to them.
    pub fn business(&self, ledgers: &[String]) -> Catalog {
        let ledgers = folded(ledgers);
        let outside = |table: &str| !ledgers.contains(&table.to_ascii_lowercase());
        Catalog {
            format_revision: self.format_revision,
            objects: self
                .objects
                .iter()
                .filter(|entry| outside(&entry.table))
                .cloned()
                .collect(),
            columns: self
                .columns
                .iter()
                .filter(|column| outside(&column.table))
                .cloned()
                .collect(),
            indexes: self
                .indexes
                .iter()
                .filter(|index| outside(&index.table))
                .cloned()
                .collect(),
            foreign_keys: self
                .foreign_keys
                .iter()
                .filter(|key| outside(&key.table))
                .cloned()
                .collect(),
            unsupported: self.unsupported.clone(),
        }
    }
}

/// A condition that holds only while the in-scope schema rows equal
/// `objects` byte for byte, compared in both directions. Columns, indexes and
/// keys follow from these definitions in the same engine.
pub fn unchanged(objects: &[Entry], d1: bool) -> Result<(String, Vec<String>), Failure> {
    compared(objects, d1, Tables::Except(&[]))
}

/// [`unchanged`] for the business schema: objects of the named ledger tables
/// are left to [`ledger_unchanged`].
pub fn business_unchanged(
    objects: &[Entry],
    ledgers: &[String],
    d1: bool,
) -> Result<(String, Vec<String>), Failure> {
    compared(objects, d1, Tables::Except(ledgers))
}

/// [`unchanged`] for one ledger table and the objects attached to it.
pub fn ledger_unchanged(
    objects: &[Entry],
    table: &str,
    d1: bool,
) -> Result<(String, Vec<String>), Failure> {
    compared(objects, d1, Tables::Only(table))
}

enum Tables<'a> {
    Except(&'a [String]),
    Only(&'a str),
}

fn compared(
    objects: &[Entry],
    d1: bool,
    tables: Tables<'_>,
) -> Result<(String, Vec<String>), Failure> {
    let rows: Vec<_> = objects
        .iter()
        .map(|entry| (&entry.kind, &entry.name, &entry.table, &entry.sql))
        .collect();
    let (fixed, mut params) = crate::json_rows(
        "fixed",
        "t, n, b, s",
        "json_extract(value, '$[0]'), json_extract(value, '$[1]'), json_extract(value, '$[2]'), json_extract(value, '$[3]')",
        &rows,
    )?;
    // Ledger names compare case-folded, as SQLite resolves them.
    let (filter, bound) = match tables {
        Tables::Except([]) => ("", None),
        Tables::Except(names) => (
            " AND lower(tbl_name) NOT IN (SELECT value FROM json_each(?))",
            Some(serde_json::to_string(&folded(names)).map_err(|_| Failure::InvalidResult)?),
        ),
        Tables::Only(name) => (" AND lower(tbl_name) = ?", Some(name.to_ascii_lowercase())),
    };
    let live = format!(
        "SELECT type COLLATE BINARY, name COLLATE BINARY, tbl_name COLLATE BINARY, sql COLLATE BINARY FROM main.sqlite_schema WHERE {SCOPE_SQL}{filter}"
    );
    let flag = if d1 { "d1" } else { "sqlite" }.to_owned();
    // `live` appears twice; each copy binds its own parameters.
    for _ in 0..2 {
        params.push(flag.clone());
        params.extend(bound.clone());
    }
    Ok((
        format!(
            "NOT EXISTS ({fixed} SELECT 1 FROM ({live} EXCEPT SELECT t, n, b, s FROM fixed) UNION ALL SELECT 1 FROM (SELECT t, n, b, s FROM fixed EXCEPT {live}))"
        ),
        params,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: &str, name: &str, table: &str, sql: Option<&str>) -> Entry {
        Entry {
            kind: kind.into(),
            name: name.into(),
            table: table.into(),
            sql: sql.map(Into::into),
        }
    }

    #[test]
    fn scope_keeps_business_objects_and_engine_indexes() {
        let keep = [
            entry(
                "table",
                "orders",
                "orders",
                Some("CREATE TABLE orders (id)"),
            ),
            entry("index", "sqlite_autoindex_orders_1", "orders", None),
            entry(
                "table",
                "d1_migrations",
                "d1_migrations",
                Some("CREATE TABLE d1_migrations (id)"),
            ),
        ];
        let drop = [
            entry(
                "table",
                "sqlite_sequence",
                "sqlite_sequence",
                Some("CREATE TABLE sqlite_sequence(name,seq)"),
            ),
            entry(
                "table",
                "_migra_head",
                "_migra_head",
                Some("CREATE TABLE _migra_head (id)"),
            ),
            entry("index", "sqlite_autoindex__migra_run_1", "_migra_run", None),
            entry(
                "table",
                "SQLITE_STAT1",
                "SQLITE_STAT1",
                Some("CREATE TABLE sqlite_stat1(tbl)"),
            ),
        ];
        assert!(keep.iter().all(|entry| in_scope(entry, false)));
        assert!(drop.iter().all(|entry| !in_scope(entry, false)));
        let kv = entry(
            "table",
            "_cf_KV",
            "_cf_KV",
            Some("CREATE TABLE _cf_KV (key)"),
        );
        assert!(in_scope(&kv, false) && !in_scope(&kv, true));
    }

    #[test]
    fn business_drops_ledgers_and_their_objects() {
        let catalog = Catalog {
            format_revision: FORMAT_REVISION,
            objects: vec![
                entry(
                    "table",
                    "orders",
                    "orders",
                    Some("CREATE TABLE orders (id)"),
                ),
                entry(
                    "table",
                    "D1_Migrations",
                    "D1_Migrations",
                    Some("CREATE TABLE D1_Migrations (id)"),
                ),
                entry(
                    "index",
                    "sqlite_autoindex_D1_Migrations_1",
                    "D1_Migrations",
                    None,
                ),
            ],
            columns: vec![],
            indexes: vec![],
            foreign_keys: vec![],
            unsupported: vec![],
        };
        let business = catalog.business(&["d1_migrations".into()]);
        assert_eq!(business.objects, catalog.objects[..1]);
    }

    #[test]
    fn evidence_has_no_null() {
        let value =
            serde_json::to_value(entry("index", "sqlite_autoindex_t_1", "t", None)).unwrap();
        assert_eq!(value.get("sql"), None);
    }

    #[test]
    fn large_schemas_split_and_oversized_objects_report_the_value_limit() {
        let sql = "x".repeat(1024);
        let objects: Vec<_> = (0..600)
            .map(|i| entry("table", &format!("t{i}"), &format!("t{i}"), Some(&sql)))
            .collect();
        let (condition, params) = unchanged(&objects, false).unwrap();
        // Two chunks, each bound once, and the scope flag on both sides.
        assert_eq!(params.len(), 4);
        assert_eq!(condition.matches("json_each(?)").count(), 2);
        assert!(
            params
                .iter()
                .all(|value| value.len() <= crate::MAX_VALUE_BYTES)
        );
        let rows: Vec<Value> = params[..2]
            .iter()
            .flat_map(|chunk| serde_json::from_str::<Vec<Value>>(chunk).unwrap())
            .collect();
        assert_eq!(rows.len(), 600);
        let huge = "x".repeat(crate::MAX_VALUE_BYTES);
        let objects = [entry("table", "t", "t", Some(&huge))];
        assert_eq!(unchanged(&objects, false).unwrap_err(), Failure::Limit);
    }
}
