//! SQL and records shared by native SQLite and D1. I/O belongs to the adapters.
#![forbid(unsafe_code)]

pub mod catalog;
mod ddl;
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

#[derive(Debug, Serialize)]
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    /// The request was stopped before submission.
    BeforeDispatch,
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
