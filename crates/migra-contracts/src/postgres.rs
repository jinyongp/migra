//! Fixed PostgreSQL payloads that carry an operator's SQL files.
use crate::{
    ArtifactRef, OpaqueId,
    sql_source::{CheckPhase, SqlSource, VersionTable},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The operation type, also the `kind` of its payload.
pub const MIGRATION_FILES: &str = "postgresql.migration.files";
/// The schema of [`MigrationFiles`], as a lock pins it. It cannot change any
/// more: published releases pinned it in the locks of their projects.
pub const MIGRATION_FILES_SCHEMA: &str =
    include_str!("../schemas/postgresql-migration-files-v1.schema.json");
/// Most files of one plan.
pub const MIGRATION_FILES_MAX: usize = 128;
/// Longest text of one entry of [`MigrationSql::sql`].
pub const SQL_PIECE_BYTES: usize = 64 * 1024;

/// `postgresql.migration.files` revision 1: the SQL files one plan runs, the
/// history they continue and everything compared before they run. Every value
/// is fixed when the plan is made. Statement boundaries are not stored: a plan
/// runs with the runtime that made it, which finds the same ones again.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MigrationFiles {
    pub kind: MigrationFilesKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub format_revision: u32,
    pub direction: Direction,
    /// Where the history these files continue comes from: the adoption
    /// evidence of the database, or this document of the baseline it started
    /// from. Absent in a baseline itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub origin: Option<ArtifactRef>,
    /// The operator's document, with the search path it resolved to.
    pub source: SqlSource,
    /// In the order they run, all in one transaction. `down` undoes the file
    /// applied last first.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 128)))]
    pub files: Vec<MigrationSql>,
    pub before: SchemaBefore,
    pub history: HistoryBefore,
    /// Limit for running the files, without the time to connect.
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 3600)))]
    pub timeout_seconds: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MigrationFilesKind {
    #[serde(rename = "postgresql.migration.files")]
    Files,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Up,
    Baseline,
    Down,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MigrationSql {
    pub name: String,
    /// The number the file name starts with, or the version of the baseline.
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[0-9]{1,19}$")))]
    pub version: String,
    /// Digest of the original file.
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[0-9a-f]{64}$")))]
    pub sha256: String,
    /// The checksum the history records for this file, in hexadecimal; absent
    /// when it records none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^([0-9a-f]{64}|[0-9a-f]{96})$"),
        extend("not" = {"type":"null"})))]
    pub checksum: Option<String>,
    /// Line of the original file where `sql` starts, from 1.
    pub line: u64,
    pub statement_count: u64,
    /// The SQL to run, in pieces that join without a separator.
    pub sql: Vec<String>,
    /// The same part of the file before its values were filled in; absent when
    /// no value changed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub template: Option<Vec<String>>,
    /// In the order they run within their phase.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "schema", schemars(length(max = 32)))]
    pub checks: Vec<MigrationCheck>,
    /// Present when `sql` undoes the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub reverts: Option<RevertedFile>,
}

/// What undoing a file starts from and goes back to.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RevertedFile {
    /// The run that applied the file.
    pub run_id: OpaqueId,
    /// The version the history goes back to.
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[0-9]{1,19}$")))]
    pub version: String,
}

/// A query that has to return `true` before or after its file, in the same
/// transaction.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MigrationCheck {
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^[A-Za-z0-9_.-]{1,64}$"))
    )]
    pub name: String,
    pub when: CheckPhase,
    /// Digest of `sql`.
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[0-9a-f]{64}$")))]
    pub sha256: String,
    /// The query with its values filled in.
    pub sql: String,
    pub planned: CheckOutcome,
}

/// What a check found when the plan was made. Applying the plan asks again.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CheckOutcome {
    /// It returned `true`.
    Passed {},
    /// It returned `false`.
    Failed {},
    /// It gave no answer: an SQLSTATE, `null_result`, `result_shape` or
    /// `volatile_function`.
    Error {
        #[cfg_attr(
            feature = "schema",
            schemars(regex(pattern = r"^([0-9A-Z]{5}|[a-z_]+)$"))
        )]
        reason: String,
    },
    /// It was not asked.
    Deferred { reason: DeferredReason },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum DeferredReason {
    /// It looks at what its file does.
    AfterEffect,
    /// It looks at what the files before its own do.
    LaterFile,
    /// It did not answer within the time a plan has.
    TimeLimit,
}

/// The catalog of the registered schemas the files start from.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SchemaBefore {
    pub basis: SchemaBasis,
    pub catalog: Value,
}

/// What the catalog was compared with when the plan was made.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SchemaBasis {
    /// Equal to the adopted schema.
    Adopted,
    /// Equal to the adopted schema, which recorded no owners or privileges.
    /// This plan fixes the present ones.
    AdoptedWithoutPrivileges,
    /// Equal to the schema the last file left.
    LastFile,
    /// Another change ran last, so nothing records the expected schema. This
    /// plan fixes the present one.
    Observed,
    /// Nothing but extensions and their objects.
    Empty,
}

/// The earlier tool's history table as the files find it, in the same form as
/// adoption keeps it.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct HistoryBefore {
    /// The columns and key that were read, or that a baseline has to leave.
    pub spec: Value,
    /// Absent before a baseline, which makes the table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub definition: Option<Value>,
    pub rows: Vec<Value>,
}

/// `version_tables` of [`HistoryBefore::spec`]. Published locks pin the schema
/// of revision 1, which knows no such tables and leaves only that value open.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VersionTables {
    pub tables: Vec<VersionTable>,
    /// What they hold. Absent before a baseline, which makes them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl HistoryBefore {
    /// The version tables that the plan moves, or nothing if they cannot be
    /// read.
    pub fn version_tables(&self) -> Option<VersionTables> {
        match self.spec.get("version_tables") {
            Some(tables) => VersionTables::deserialize(tables).ok(),
            None => Some(VersionTables::default()),
        }
    }
}

/// Cut `sql` into pieces of at most [`SQL_PIECE_BYTES`], at character
/// boundaries.
pub fn pieces(sql: &str) -> Vec<String> {
    let mut rest = sql;
    let mut pieces = vec![];
    while !rest.is_empty() {
        let mut end = rest.len().min(SQL_PIECE_BYTES);
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        let (piece, tail) = rest.split_at(end);
        pieces.push(piece.to_owned());
        rest = tail;
    }
    pieces
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pieces_join_to_the_same_text_and_never_cut_a_character() {
        assert!(pieces("").is_empty());
        assert_eq!(pieces("select 1"), ["select 1"]);
        let text = format!(
            "{}{}",
            "a".repeat(SQL_PIECE_BYTES - 1),
            "주문".repeat(40_000)
        );
        let cut = pieces(&text);
        assert!(cut.len() > 1);
        assert!(cut.iter().all(|piece| piece.len() <= SQL_PIECE_BYTES));
        assert_eq!(cut.concat(), text);
    }
}
