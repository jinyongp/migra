//! SQL and records shared by native SQLite and D1. I/O belongs to the adapters.
#![forbid(unsafe_code)]

pub mod catalog;
mod ddl;
pub mod evidence;
pub mod external_file;
pub mod journal;
pub mod ledger;

pub use ddl::{Object, SchemaOperation};
pub use migra_contracts::sqlite::{Column, Operation, Scalar, Witness};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

pub const OPERATION: &str = "sqlite.schema.transactional";
pub const SCOPE: &str = "sqlite.database";
pub const MAX_SQL_BYTES: usize = 100_000;
pub const MAX_PARAMS: usize = 100;
pub const MAX_VALUE_BYTES: usize = 512 * 1024;
/// One serialized D1 REST request.
pub const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct Statement {
    pub sql: String,
    pub params: Vec<String>,
}

impl Statement {
    pub fn new(sql: impl Into<String>, params: Vec<String>) -> Self {
        Self {
            sql: sql.into(),
            params,
        }
    }

    pub fn sql(sql: impl Into<String>) -> Self {
        Self::new(sql, vec![])
    }

    pub fn within_limits(&self) -> bool {
        self.sql.len() <= MAX_SQL_BYTES
            && self.params.len() <= MAX_PARAMS
            && self
                .params
                .iter()
                .all(|value| value.len() <= MAX_VALUE_BYTES)
    }
}

pub type Row = BTreeMap<String, Value>;
pub type BatchResult = Vec<Vec<Row>>;

/// A common table expression `name(columns)` over `rows`, bound as JSON
/// arrays split at row boundaries so each value stays within
/// [`MAX_VALUE_BYTES`]. `select` reads one `json_each` row as `value`.
/// A single row that does not fit is a limit.
pub(crate) fn json_rows<T: Serialize>(
    name: &str,
    columns: &str,
    select: &str,
    rows: &[T],
) -> Result<(String, Vec<String>), Failure> {
    let mut chunks = vec![String::from("[")];
    for row in rows {
        let row = serde_json::to_string(row).map_err(|_| Failure::InvalidResult)?;
        if row.len() + 2 > MAX_VALUE_BYTES {
            return Err(Failure::Limit);
        }
        let last = chunks.last_mut().expect("one chunk");
        // The separator and the closing bracket must still fit.
        if last.len() > 1 && last.len() + row.len() + 2 > MAX_VALUE_BYTES {
            chunks.push(String::from("["));
        }
        let last = chunks.last_mut().expect("one chunk");
        if last.len() > 1 {
            last.push(',');
        }
        last.push_str(&row);
    }
    for chunk in &mut chunks {
        chunk.push(']');
    }
    let parts = vec![format!("SELECT {select} FROM json_each(?)"); chunks.len()];
    Ok((
        format!("WITH {name}({columns}) AS ({})", parts.join(" UNION ALL ")),
        chunks,
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    /// The request was stopped before submission.
    BeforeDispatch,
    /// The service did not accept the credential, so nothing ran.
    SignIn,
    Limit,
    Busy,
    Denied,
    /// The engine rejected a statement and the whole batch rolled back.
    RolledBack,
    /// A submitted request may still commit.
    Indeterminate,
    InvalidResult,
}

pub trait Transport: Send + Sync {
    fn query(
        &self,
        batch: &[Statement],
        write: bool,
        timeout: std::time::Duration,
    ) -> Result<BatchResult, Failure>;
}
