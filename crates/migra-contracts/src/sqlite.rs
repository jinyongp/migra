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

/// `sqlite.migration.file` revision 1: one fixed migration file of an
/// adopted external tool, the schemas around it, and the ledger row that
/// records it. Every value is fixed when the plan is made.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MigrationFile {
    pub kind: MigrationFileKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub format_revision: u32,
    /// The external history format, such as `wrangler.d1`.
    pub source_type: String,
    /// The fixed reader binding the file belongs to.
    pub binding: crate::ArtifactRef,
    pub file: FileSource,
    pub mode: FileMode,
    /// The statements in file order, each the exact span SQLite prepared.
    pub statements: Vec<FileStatement>,
    /// The tables a foreign key check after the file reads: those with a
    /// foreign key whose rows, definition or parent the file may change.
    pub checked: Vec<String>,
    /// The business schema before and after the file.
    pub before: crate::ArtifactRef,
    pub after: crate::ArtifactRef,
    pub ledger: FileLedger,
    /// Ledger tables the file must not touch.
    pub protected: Vec<String>,
    pub cascades: Vec<Cascade>,
    pub allow_cascade: Vec<String>,
    /// The approval of the applied run this plan records, if it is the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub approval: Option<crate::ArtifactRef>,
    /// The ledger rows after the file, for the next plan.
    pub prefix: crate::ArtifactRef,
}

/// A file that a plan runs before the one its [`MigrationFile`] describes. The
/// document that [`MigrationFile::prefix`] names lists them under `files`:
/// published locks pin the schema of revision 1, which describes one file and
/// leaves only that document open. `before` and `ledger.rows` are from before
/// the first file, and the ledger rows of all of them end the entries.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EarlierFile {
    pub name: String,
    pub sha256: String,
    /// The file text as approved.
    pub text: String,
    pub statements: Vec<FileStatement>,
    pub checked: Vec<String>,
    pub cascades: Vec<Cascade>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MigrationFileKind {
    #[serde(rename = "sqlite.migration.file")]
    File,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FileSource {
    pub name: String,
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[0-9a-f]{64}$")))]
    pub sha256: String,
    /// The file text as approved.
    pub source: crate::ArtifactRef,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum FileMode {
    Online,
    Maintenance,
    Unspecified,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FileStatement {
    pub line: u64,
    pub column: u64,
    pub sql: String,
    /// `PRAGMA defer_foreign_keys = OFF`: no foreign key violation may be
    /// pending before it in the `checked` tables.
    pub releases_deferral: bool,
    /// The tables a foreign key check before a releasing statement reads;
    /// empty for other statements.
    pub checked: Vec<String>,
}

/// The ledger the file is recorded in, as read when the plan was made.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FileLedger {
    pub table: String,
    /// The ledger table and the objects attached to it.
    pub objects: Vec<CatalogEntry>,
    /// Canonical rows in key order.
    pub rows: Vec<String>,
    /// `sqlite_sequence.seq`, left out without a row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub sequence: Option<String>,
    /// The id the new row gets.
    pub next_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CatalogEntry {
    pub kind: String,
    pub name: String,
    pub table: String,
    /// Left out for an index SQLite creates for a constraint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub sql: Option<String>,
}

/// A child table whose rows a `DROP TABLE` of `parent` deletes or changes.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Cascade {
    pub parent: String,
    pub child: String,
    pub action: CascadeAction,
    pub line: u64,
    pub column: u64,
    pub columns: Vec<KeyColumn>,
    /// Allowed children are left out of the row check.
    pub allowed: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CascadeAction {
    Cascade,
    SetNull,
    SetDefault,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct KeyColumn {
    pub name: String,
    /// The default expression as `sqlite_schema` spells it; left out for none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub default: Option<String>,
}
