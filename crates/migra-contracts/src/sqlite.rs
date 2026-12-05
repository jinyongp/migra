//! Fixed SQLite family payloads and schema observations.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Scalar {
    Integer,
    Real,
    Text,
    Blob,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Column {
    pub name: String,
    pub r#type: Scalar,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    CreateTable {
        table: String,
        columns: Vec<Column>,
        primary_key: Option<String>,
    },
    AddNullableColumn {
        table: String,
        column: Column,
    },
    CreateIndex {
        table: String,
        index: String,
        columns: Vec<String>,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Witness {
    Absent {
        name: String,
    },
    Table {
        name: String,
        definition: String,
        absent: Option<String>,
    },
}
