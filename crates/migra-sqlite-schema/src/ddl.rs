use crate::{Column, Operation, Scalar, Statement, Witness};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Object {
    pub name: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub definition: Option<String>,
}

fn valid(name: &str) -> bool {
    let folded = name.to_ascii_lowercase();
    !name.is_empty()
        && name.len() <= 256
        && !name.chars().any(char::is_control)
        && !folded.starts_with("sqlite_")
        && !folded.starts_with("_migra_")
        && folded != "_cf_kv"
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn distinct<'a>(names: impl IntoIterator<Item = &'a str>) -> bool {
    let mut seen = BTreeSet::new();
    names
        .into_iter()
        .all(|name| valid(name) && seen.insert(name.to_ascii_lowercase()))
}

fn column_sql(column: &Column) -> String {
    let scalar = match column.r#type {
        Scalar::Integer => "INTEGER",
        Scalar::Real => "REAL",
        Scalar::Text => "TEXT",
        Scalar::Blob => "BLOB",
    };
    format!("{} {scalar}", quoted(&column.name))
}

pub trait SchemaOperation {
    fn table(&self) -> &str;
    fn statement(&self) -> Option<Statement>;
    fn observe(&self, objects: &[Object], columns: &[String]) -> Option<Witness>;
    fn columns_query(&self) -> Option<Statement>;
}

impl SchemaOperation for Operation {
    fn table(&self) -> &str {
        match self {
            Self::CreateTable { table, .. }
            | Self::AddNullableColumn { table, .. }
            | Self::CreateIndex { table, .. } => table,
        }
    }

    fn statement(&self) -> Option<Statement> {
        if !valid(self.table()) {
            return None;
        }
        let table = quoted(self.table());
        let sql = match self {
            Self::CreateTable {
                columns,
                primary_key,
                ..
            } if (1..=100).contains(&columns.len())
                && distinct(columns.iter().map(|column| column.name.as_str())) =>
            {
                let mut definitions: Vec<_> = columns.iter().map(column_sql).collect();
                if let Some(key) = primary_key {
                    if !columns
                        .iter()
                        .any(|column| column.name.eq_ignore_ascii_case(key))
                    {
                        return None;
                    }
                    definitions.push(format!("PRIMARY KEY ({})", quoted(key)));
                }
                format!("CREATE TABLE {table} ({}) STRICT", definitions.join(", "))
            }
            Self::AddNullableColumn { column, .. } if valid(&column.name) => {
                format!("ALTER TABLE {table} ADD COLUMN {}", column_sql(column))
            }
            Self::CreateIndex { index, columns, .. }
                if valid(index)
                    && (1..=100).contains(&columns.len())
                    && distinct(columns.iter().map(String::as_str)) =>
            {
                let columns: Vec<_> = columns.iter().map(|name| quoted(name)).collect();
                format!(
                    "CREATE INDEX {} ON {table} ({})",
                    quoted(index),
                    columns.join(", ")
                )
            }
            _ => return None,
        };
        Some(Statement::sql(sql))
    }

    fn observe(&self, objects: &[Object], columns: &[String]) -> Option<Witness> {
        self.statement()?;
        let exists = |name: &str| {
            objects
                .iter()
                .any(|object| object.name.eq_ignore_ascii_case(name))
        };
        let has_column = |name: &str| columns.iter().any(|seen| seen.eq_ignore_ascii_case(name));
        let table = |name: &str, absent| {
            let source = objects
                .iter()
                .find(|object| object.kind == "table" && object.name.eq_ignore_ascii_case(name))?;
            let definition = source.definition.as_ref()?.clone();
            definition
                .starts_with("CREATE TABLE ")
                .then(|| Witness::Table {
                    name: name.into(),
                    definition,
                    absent,
                })
        };
        match self {
            Self::CreateTable { table, .. } if !exists(table) => Some(Witness::Absent {
                name: table.clone(),
            }),
            Self::AddNullableColumn {
                table: name,
                column,
            } if !has_column(&column.name) => table(name, None),
            Self::CreateIndex {
                table: name,
                index,
                columns,
            } if !exists(index) && columns.iter().all(|name| has_column(name)) => {
                table(name, Some(index.clone()))
            }
            _ => None,
        }
    }

    fn columns_query(&self) -> Option<Statement> {
        match self {
            Self::CreateTable { .. } => None,
            _ => Some(Statement::sql(format!(
                "PRAGMA main.table_xinfo({})",
                quoted(self.table())
            ))),
        }
    }
}

pub(crate) fn condition(witness: &Witness, params: &mut Vec<String>) -> &'static str {
    match witness {
        Witness::Absent { name } => {
            params.push(name.clone());
            "NOT EXISTS (SELECT 1 FROM main.sqlite_schema WHERE name = ? COLLATE NOCASE)"
        }
        Witness::Table {
            name,
            definition,
            absent,
        } => {
            params.extend([name.clone(), definition.clone()]);
            if let Some(absent) = absent {
                params.push(absent.clone());
                "EXISTS (SELECT 1 FROM main.sqlite_schema WHERE name = ? COLLATE NOCASE AND type = 'table' AND sql = ?) AND NOT EXISTS (SELECT 1 FROM main.sqlite_schema WHERE name = ? COLLATE NOCASE)"
            } else {
                "EXISTS (SELECT 1 FROM main.sqlite_schema WHERE name = ? COLLATE NOCASE AND type = 'table' AND sql = ?)"
            }
        }
    }
}
